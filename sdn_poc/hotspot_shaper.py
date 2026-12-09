"""
WinDivert Inline Windows Mobile Hotspot Packet Shaper (Layer.NETWORK_FORWARD)

Intercepts real forwarded IPv4 packets belonging to devices connected to this laptop's
Windows Mobile Hotspot (192.168.137.0/24) and enforces:
  1. Per-device OFPP_DROP blocking (drops all forwarded packets for blocked IPs).
  2. Per-device OpenFlow 1.3 OFPMBT_DROP token-bucket rate policing driven by the
     HiGHS LP optimizer's allocated Mbps (triggers natural TCP congestion control on
     connected phones/laptops to cap their real internet speed).
  3. Real per-device forwarded throughput (Mbps), passed packets, and dropped packets.

Requirements for live kernel interception:
  - `pip install pydivert`
  - Run the SDN Controller as Administrator (e.g., via `run_poc_admin.bat`)
  - Windows Mobile Hotspot enabled (subnet 192.168.137.0/24)
"""

import atexit
import ctypes
import threading
import time
from typing import Any, Dict, Optional

try:
    import pydivert
    PYDIVERT_AVAILABLE = True
except ImportError:
    pydivert = None
    PYDIVERT_AVAILABLE = False


HOTSPOT_SUBNET_PREFIX = "192.168.137."
HOTSPOT_FILTER = (
    "ip and ("
    "(ip.SrcAddr >= 192.168.137.2 and ip.SrcAddr <= 192.168.137.254) or "
    "(ip.DstAddr >= 192.168.137.2 and ip.DstAddr <= 192.168.137.254)"
    ")"
)


class DeviceTokenBucket:
    """Stateful per-device OFPMBT_DROP token bucket for real forwarded IPv4 packets."""

    def __init__(self, ip: str, policy: str = "f_stream", rate_mbps: float = 0.0):
        self.ip = ip
        self.policy = policy
        self.rate_mbps = max(0.0, float(rate_mbps))
        self.rate_bytes_per_sec = (self.rate_mbps * 1_000_000.0) / 8.0
        # 120ms burst window (min 16 KB) so TCP handshakes & small control packets flow smoothly
        self.burst_bytes = max(32768.0, self.rate_bytes_per_sec * 0.25)
        self.tokens_bytes = self.burst_bytes
        self.last_refill_ts = time.perf_counter()

        self.packets_passed = 0
        self.packets_dropped = 0
        self.bytes_passed = 0
        self.bytes_dropped = 0

        self._window_bytes = 0
        self._window_start_ts = self.last_refill_ts
        self.live_mbps = 0.0

    def update_policy(self, policy: str, rate_mbps: float):
        now = time.perf_counter()
        self._refill(now)
        self.policy = policy
        self.rate_mbps = max(0.0, float(rate_mbps))
        self.rate_bytes_per_sec = (self.rate_mbps * 1_000_000.0) / 8.0
        self.burst_bytes = max(32768.0, self.rate_bytes_per_sec * 0.25)
        self.tokens_bytes = min(self.tokens_bytes, self.burst_bytes)

    def _refill(self, now: float):
        dt = max(0.0, now - self.last_refill_ts)
        self.last_refill_ts = now
        if self.rate_bytes_per_sec > 0:
            self.tokens_bytes = min(
                self.burst_bytes,
                self.tokens_bytes + self.rate_bytes_per_sec * dt,
            )

    def _update_rate_window(self, now: float, passed_bytes: int):
        self._window_bytes += passed_bytes
        dt = now - self._window_start_ts
        if dt >= 0.5:
            self.live_mbps = round((self._window_bytes * 8.0) / (dt * 1_000_000.0), 2)
            self._window_bytes = 0
            self._window_start_ts = now

    def evaluate_packet(self, pkt_len: int, sdn_mode: str, now: Optional[float] = None) -> bool:
        """
        Decides whether to forward (`True`) or drop (`False`) a real intercepted IPv4 packet.
        """
        ts = now if now is not None else time.perf_counter()

        # 1. Explicit OFPP_DROP block always drops regardless of FIFO/SDN mode
        if self.policy == "BLOCK":
            self.packets_dropped += 1
            self.bytes_dropped += pkt_len
            self._update_rate_window(ts, 0)
            return False

        # 2. In Legacy FIFO mode, no OpenFlow meters are enforced — forward everything
        if sdn_mode != "SDN_LP" or self.rate_mbps <= 0.0:
            self.packets_passed += 1
            self.bytes_passed += pkt_len
            self._update_rate_window(ts, pkt_len)
            return True

        # 3. In SDN_LP mode, enforce OpenFlow 1.3 OFPMBT_DROP token-bucket policing
        self._refill(ts)
        if self.tokens_bytes >= pkt_len:
            self.tokens_bytes -= pkt_len
            self.packets_passed += 1
            self.bytes_passed += pkt_len
            self._update_rate_window(ts, pkt_len)
            return True

        self.packets_dropped += 1
        self.bytes_dropped += pkt_len
        self._update_rate_window(ts, 0)
        return False


class HotspotWinDivertShaper:
    """
    Background WinDivert packet interceptor for Windows Mobile Hotspot clients (192.168.137.0/24).
    Gracefully disables itself when pydivert is absent or process lacks Administrator elevation.
    """

    def __init__(self, auto_start: bool = True):
        self._lock = threading.Lock()
        self.mode: str = "SDN_LP"
        self.buckets: Dict[str, DeviceTokenBucket] = {}
        self.custom_rate_caps: Dict[str, float] = {}

        self.pydivert_installed: bool = PYDIVERT_AVAILABLE
        self.is_admin: bool = self._check_is_admin()
        self.active: bool = False
        self.status_message: str = "Initializing..."
        self.total_packets_passed: int = 0
        self.total_packets_dropped: int = 0
        self.total_bytes_passed: int = 0
        self.total_bytes_dropped: int = 0
        self.send_errors: int = 0
        self.last_error: str = ""
        self._consecutive_send_errors: int = 0

        self._stop_event = threading.Event()
        self._handle = None          # Passive Flag.SNIFF monitor (never blocks/alters uncapped traffic)
        self._thread: Optional[threading.Thread] = None

        self._drop_handle = None     # Kernel Flag.DROP handle for explicitly BLOCKed Hotspot IPs
        self._drop_filter: str = ""

        self._shape_handle = None    # Targeted NETWORK_FORWARD handle ONLY for actively throttled Hotspot IPs
        self._shape_filter: str = ""
        self._shape_stop = threading.Event()
        self._shape_thread: Optional[threading.Thread] = None

        atexit.register(self.stop)
        if auto_start:
            self.start()

    @staticmethod
    def _check_is_admin() -> bool:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def start(self) -> bool:
        with self._lock:
            if self.active:
                return True
            if not self.pydivert_installed:
                self.status_message = "Install pydivert (pip install pydivert)"
                return False
            if not self.is_admin:
                self.status_message = "Run as Admin for WinDivert Inline Shaping"
                return False

            try:
                # Passive Flag.SNIFF monitor: measures live Mbps/packets for all Hotspot clients
                # WITHOUT intercepting or re-injecting uncapped TCP/HTTPS/Speedtest traffic.
                handle = pydivert.WinDivert(
                    HOTSPOT_FILTER,
                    layer=pydivert.Layer.NETWORK_FORWARD,
                    priority=10,
                    flags=pydivert.Flag.SNIFF,
                )
                handle.open()
                self._handle = handle
                self._stop_event.clear()
                self.active = True
                self.status_message = "WinDivert Active (SNIFF + On-Demand Inline QoS)"
                self._thread = threading.Thread(target=self._sniff_loop, name="WinDivertHotspotSniff", daemon=True)
                self._thread.start()
                self._reconcile_enforcement_locked()
                return True
            except Exception as e:
                self.active = False
                self._handle = None
                self.status_message = f"WinDivert unavailable: {e}"
                return False

    def stop(self):
        self._stop_event.set()
        self._shape_stop.set()
        with self._lock:
            handles = [self._handle, self._drop_handle, self._shape_handle]
            self._handle = None
            self._drop_handle = None
            self._drop_filter = ""
            self._shape_handle = None
            self._shape_filter = ""
            self.active = False
        for h in handles:
            if h is not None:
                try:
                    h.close()
                except Exception:
                    pass

    @staticmethod
    def _build_ip_filter(ips) -> str:
        valid = sorted(ip for ip in ips if ip and ip.startswith(HOTSPOT_SUBNET_PREFIX) and ip != "192.168.137.1")
        if not valid:
            return ""
        clauses = [f"(ip.SrcAddr == {ip} or ip.DstAddr == {ip})" for ip in valid]
        return "ip and (" + " or ".join(clauses) + ")"

    def _reconcile_enforcement_locked(self):
        """
        Syncs kernel Flag.DROP (for BLOCKed IPs) and targeted NETWORK_FORWARD (ONLY for actively
        throttled IPs in SDN_LP mode). Uncapped / FIFO / Priority devices stay 100% native kernel speed.
        Caller must hold self._lock.
        """
        if not self.active or not self.pydivert_installed or not self.is_admin:
            return

        blocked_ips = [ip for ip, b in self.buckets.items() if b.policy == "BLOCK"]
        throttled_ips = [
            ip for ip, b in self.buckets.items()
            if b.policy != "BLOCK" and self.mode == "SDN_LP" and b.rate_mbps > 0.0
        ]

        # 1. Reconcile kernel-level DROP handle for BLOCKed IPs
        want_drop_filter = self._build_ip_filter(blocked_ips)
        if want_drop_filter != self._drop_filter:
            if self._drop_handle is not None:
                try:
                    self._drop_handle.close()
                except Exception:
                    pass
                self._drop_handle = None
            self._drop_filter = ""
            if want_drop_filter:
                try:
                    dh = pydivert.WinDivert(
                        want_drop_filter,
                        layer=pydivert.Layer.NETWORK_FORWARD,
                        priority=0,
                        flags=pydivert.Flag.DROP,
                    )
                    dh.open()
                    self._drop_handle = dh
                    self._drop_filter = want_drop_filter
                except Exception as e:
                    self.last_error = f"DROP handle error: {e}"

        # 2. Reconcile targeted inline shaping handle ONLY for throttled IPs
        want_shape_filter = self._build_ip_filter(throttled_ips)
        if want_shape_filter != self._shape_filter:
            self._shape_stop.set()
            if self._shape_handle is not None:
                try:
                    self._shape_handle.close()
                except Exception:
                    pass
                self._shape_handle = None
            self._shape_filter = ""
            if want_shape_filter:
                try:
                    sh = pydivert.WinDivert(
                        want_shape_filter,
                        layer=pydivert.Layer.NETWORK_FORWARD,
                        priority=1,
                    )
                    sh.open()
                    self._shape_handle = sh
                    self._shape_filter = want_shape_filter
                    self._shape_stop = threading.Event()
                    self._shape_thread = threading.Thread(
                        target=self._shape_loop,
                        args=(sh, self._shape_stop),
                        name="WinDivertHotspotShape",
                        daemon=True,
                    )
                    self._shape_thread.start()
                except Exception as e:
                    self.last_error = f"Shape handle error: {e}"

    def set_mode(self, mode: str):
        with self._lock:
            self.mode = mode
            self._reconcile_enforcement_locked()

    def set_device_rule(self, ip: str, policy: str, rate_mbps: float):
        """Sets or updates the real inline rate limit / block rule for a Hotspot device IP."""
        if not ip:
            return
        with self._lock:
            # If the user set an explicit per-device custom Mbps cap, honor it (unless BLOCK)
            if policy == "BLOCK":
                effective_rate = 0.0
            elif ip in self.custom_rate_caps and self.custom_rate_caps[ip] > 0:
                effective_rate = self.custom_rate_caps[ip]
            else:
                # Priority classes (f_lms, f_video, f_admin) run uncapped unless explicitly throttled
                effective_rate = 0.0 if policy in ("f_lms", "f_video", "f_admin") else max(0.1, float(rate_mbps))
            if ip in self.buckets:
                self.buckets[ip].update_policy(policy, effective_rate)
            else:
                self.buckets[ip] = DeviceTokenBucket(ip, policy=policy, rate_mbps=effective_rate)
            self._reconcile_enforcement_locked()

    def set_device_custom_rate(self, ip: str, rate_mbps: float, fallback_policy: str = "f_stream", fallback_rate_mbps: float = 0.0):
        """
        Sets an explicit custom Mbps cap for a Hotspot device IP (`rate_mbps > 0`),
        or clears it (`rate_mbps <= 0`) back to automatic LP/queue behavior.
        """
        if not ip:
            return
        with self._lock:
            val = round(float(rate_mbps), 2)
            if val > 0:
                val = max(0.05, min(1000.0, val))
                self.custom_rate_caps[ip] = val
                cur_pol = self.buckets[ip].policy if ip in self.buckets else fallback_policy
                eff = 0.0 if cur_pol == "BLOCK" else val
                if ip in self.buckets:
                    self.buckets[ip].update_policy(cur_pol, eff)
                else:
                    self.buckets[ip] = DeviceTokenBucket(ip, policy=cur_pol, rate_mbps=eff)
            else:
                self.custom_rate_caps.pop(ip, None)
                cur_pol = self.buckets[ip].policy if ip in self.buckets else fallback_policy
                eff = 0.0 if cur_pol in ("BLOCK", "f_lms", "f_video", "f_admin") else max(0.1, float(fallback_rate_mbps))
                if ip in self.buckets:
                    self.buckets[ip].update_policy(cur_pol, eff)
            self._reconcile_enforcement_locked()

    def sync_policy_rates(self, device_policies: Dict[str, str], alloc_by_flow: Dict[str, float]):
        """Re-syncs all per-device WinDivert token buckets whenever LP allocations change."""
        with self._lock:
            all_ips = set(device_policies.keys()) | set(self.custom_rate_caps.keys())
            for ip in all_ips:
                pol = device_policies.get(ip, self.buckets[ip].policy if ip in self.buckets else "f_lms")
                if pol == "BLOCK":
                    rate = 0.0
                elif ip in self.custom_rate_caps and self.custom_rate_caps[ip] > 0:
                    rate = self.custom_rate_caps[ip]
                else:
                    rate = 0.0 if pol in ("f_lms", "f_video", "f_admin") else max(0.1, float(alloc_by_flow.get(pol, 1.0)))
                if ip in self.buckets:
                    self.buckets[ip].update_policy(pol, rate)
                else:
                    self.buckets[ip] = DeviceTokenBucket(ip, policy=pol, rate_mbps=rate)
            self._reconcile_enforcement_locked()

    def _extract_client_ip(self, src_addr: str, dst_addr: str) -> Optional[str]:
        if src_addr and src_addr.startswith(HOTSPOT_SUBNET_PREFIX) and src_addr != "192.168.137.1":
            return src_addr
        if dst_addr and dst_addr.startswith(HOTSPOT_SUBNET_PREFIX) and dst_addr != "192.168.137.1":
            return dst_addr
        return None

    @staticmethod
    def _is_essential_control_packet(packet) -> bool:
        """Keep DNS (53), DHCP (67/68), and ICMP flowing unless the device is explicitly BLOCKed."""
        try:
            if getattr(packet, "icmp", None) is not None:
                return True
            src_port = getattr(packet, "src_port", None)
            dst_port = getattr(packet, "dst_port", None)
            if src_port in (53, 67, 68) or dst_port in (53, 67, 68):
                return True
        except Exception:
            pass
        return False

    def _reinject_packet(self, handle, packet) -> bool:
        """
        Re-inject a forwarded packet with properly recalculated WinDivert 2.2 checksums.
        Works around a pydivert 4.0.1 bug where Packet.recalculate_checksums() sets
        IPChecksum/TCPChecksum/UDPChecksum = 1 *before* calling WinDivertHelperCalcChecksums,
        causing WinDivert 2.2 to skip recomputing hardware-offloaded checksums.
        """
        try:
            raw = getattr(packet, "raw", None)
            addr = getattr(packet, "wd_addr", None)
            if raw is not None and addr is not None and pydivert is not None:
                # Only recalculate when a hardware-offloaded checksum flag is unset (0)
                if not (addr.IPChecksum and (addr.TCPChecksum or addr.UDPChecksum)):
                    from pydivert import windivert_dll
                    addr.IPChecksum = 0
                    addr.TCPChecksum = 0
                    addr.UDPChecksum = 0
                    buff = (ctypes.c_char * len(raw)).from_buffer(raw)
                    windivert_dll.WinDivertHelperCalcChecksums(
                        ctypes.byref(buff), len(raw), ctypes.byref(addr), 0
                    )
            handle.send(packet, recalculate_checksum=False)
            self._consecutive_send_errors = 0
            return True
        except Exception as e:
            self.send_errors += 1
            self._consecutive_send_errors += 1
            self.last_error = str(e)
            # Fail-open: if WinDivert cannot re-inject packets, release the handle so Hotspot internet never stalls
            if self._consecutive_send_errors >= 25:
                self.status_message = f"WinDivert paused (fail-open after send error: {e})"
                self._stop_event.set()
                try:
                    handle.close()
                except Exception:
                    pass
                with self._lock:
                    self._handle = None
                    self.active = False
            return False

    def _sniff_loop(self):
        """Passive Flag.SNIFF telemetry loop: never blocks or re-injects packets."""
        while not self._stop_event.is_set():
            h = self._handle
            if h is None:
                break
            try:
                packet = h.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                time.sleep(0.01)
                continue
            if packet is None:
                continue
            try:
                client_ip = self._extract_client_ip(getattr(packet, "src_addr", ""), getattr(packet, "dst_addr", ""))
                if not client_ip:
                    continue
                pkt_len = len(packet.raw) if getattr(packet, "raw", None) is not None else 1500
                now = time.perf_counter()
                with self._lock:
                    bucket = self.buckets.get(client_ip)
                    if bucket is None:
                        bucket = DeviceTokenBucket(client_ip, policy="f_lms", rate_mbps=0.0)
                        self.buckets[client_ip] = bucket
                    # Only count here for devices NOT currently handled by the active shape loop
                    if not (bucket.policy != "BLOCK" and self.mode == "SDN_LP" and bucket.rate_mbps > 0.0):
                        bucket.packets_passed += 1
                        bucket.bytes_passed += pkt_len
                        bucket._update_rate_window(now, pkt_len)
                        self.total_packets_passed += 1
                        self.total_bytes_passed += pkt_len
            except Exception:
                pass

    def _shape_loop(self, handle, stop_evt: threading.Event):
        """Targeted inline shaping loop: ONLY active for explicitly throttled Hotspot IPs."""
        while not stop_evt.is_set() and not self._stop_event.is_set():
            try:
                packet = handle.recv()
            except Exception:
                if stop_evt.is_set() or self._stop_event.is_set():
                    break
                time.sleep(0.01)
                continue

            if packet is None:
                continue

            try:
                client_ip = self._extract_client_ip(getattr(packet, "src_addr", ""), getattr(packet, "dst_addr", ""))
                pkt_len = len(packet.raw) if getattr(packet, "raw", None) is not None else 1500
                is_essential = self._is_essential_control_packet(packet)

                allow = True
                if client_ip:
                    with self._lock:
                        bucket = self.buckets.get(client_ip)
                        if bucket is not None:
                            if is_essential and bucket.policy != "BLOCK":
                                bucket.packets_passed += 1
                                bucket.bytes_passed += pkt_len
                                allow = True
                            else:
                                allow = bucket.evaluate_packet(pkt_len, self.mode)
                            if allow:
                                self.total_packets_passed += 1
                                self.total_bytes_passed += pkt_len
                            else:
                                self.total_packets_dropped += 1
                                self.total_bytes_dropped += pkt_len

                if allow:
                    self._reinject_packet(handle, packet)
            except Exception:
                self._reinject_packet(handle, packet)

    def get_status(self) -> Dict[str, Any]:
        now = time.perf_counter()
        with self._lock:
            per_device = {}
            for ip, b in self.buckets.items():
                # Decay live_mbps to 0 if no packets seen in last 2 seconds
                if (now - b._window_start_ts) > 2.0:
                    b.live_mbps = 0.0
                    b._window_bytes = 0
                    b._window_start_ts = now
                per_device[ip] = {
                    "policy": b.policy,
                    "rate_limit_mbps": round(b.rate_mbps, 2),
                    "live_mbps": b.live_mbps,
                    "packets_passed": b.packets_passed,
                    "packets_dropped": b.packets_dropped,
                    "bytes_passed": b.bytes_passed,
                    "bytes_dropped": b.bytes_dropped,
                }
            return {
                "pydivert_installed": self.pydivert_installed,
                "is_admin": self.is_admin,
                "active": self.active,
                "status_message": self.status_message,
                "total_packets_passed": self.total_packets_passed,
                "total_packets_dropped": self.total_packets_dropped,
                "total_mb_passed": round(self.total_bytes_passed / (1024 * 1024), 2),
                "total_mb_dropped": round(self.total_bytes_dropped / (1024 * 1024), 2),
                "send_errors": self.send_errors,
                "last_error": self.last_error,
                "devices": per_device,
            }
