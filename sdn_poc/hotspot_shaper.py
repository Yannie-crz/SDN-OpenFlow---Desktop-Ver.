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
        self.burst_bytes = max(16384.0, self.rate_bytes_per_sec * 0.12)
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
        self.burst_bytes = max(16384.0, self.rate_bytes_per_sec * 0.12)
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

        self._stop_event = threading.Event()
        self._handle = None
        self._thread: Optional[threading.Thread] = None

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
                handle = pydivert.WinDivert(
                    HOTSPOT_FILTER,
                    layer=pydivert.Layer.NETWORK_FORWARD,
                    priority=0,
                )
                handle.open()
                self._handle = handle
                self._stop_event.clear()
                self.active = True
                self.status_message = "WinDivert Inline Active (192.168.137.0/24)"
                self._thread = threading.Thread(target=self._packet_loop, name="WinDivertHotspotShaper", daemon=True)
                self._thread.start()
                return True
            except Exception as e:
                self.active = False
                self._handle = None
                self.status_message = f"WinDivert unavailable: {e}"
                return False

    def stop(self):
        self._stop_event.set()
        with self._lock:
            h = self._handle
            self._handle = None
            self.active = False
        if h is not None:
            try:
                h.close()
            except Exception:
                pass

    def set_mode(self, mode: str):
        with self._lock:
            self.mode = mode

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

    def _extract_client_ip(self, src_addr: str, dst_addr: str) -> Optional[str]:
        if src_addr and src_addr.startswith(HOTSPOT_SUBNET_PREFIX) and src_addr != "192.168.137.1":
            return src_addr
        if dst_addr and dst_addr.startswith(HOTSPOT_SUBNET_PREFIX) and dst_addr != "192.168.137.1":
            return dst_addr
        return None

    def _packet_loop(self):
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
                pkt_len = len(packet.raw) if getattr(packet, "raw", None) is not None else 1500

                allow = True
                if client_ip:
                    with self._lock:
                        bucket = self.buckets.get(client_ip)
                        if bucket is None:
                            # Auto-track newly seen Hotspot clients (uncapped until assigned a policy)
                            bucket = DeviceTokenBucket(client_ip, policy="f_lms", rate_mbps=0.0)
                            self.buckets[client_ip] = bucket
                        allow = bucket.evaluate_packet(pkt_len, self.mode)
                        if allow:
                            self.total_packets_passed += 1
                            self.total_bytes_passed += pkt_len
                        else:
                            self.total_packets_dropped += 1
                            self.total_bytes_dropped += pkt_len

                if allow:
                    h.send(packet)
            except Exception:
                # Never silently stall the hotspot if an unexpected packet format appears
                try:
                    h.send(packet)
                except Exception:
                    pass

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
                "devices": per_device,
            }
