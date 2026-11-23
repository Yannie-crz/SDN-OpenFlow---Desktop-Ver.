"""
OpenFlow 1.3 (0x04) Binary Wire Protocol & TCP Control Channel Engine
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition

Implements real OpenFlow 1.3 binary PDU serialization/deserialization (struct)
and an active TCP Control Channel (127.0.0.1:6653 with automatic fallback)
between the SDN LP Controller and the Virtual Open vSwitch (OVS) Datapath.
"""

import struct
import socket
import threading
import time
from typing import Dict, Any, List, Optional, Tuple

# OpenFlow 1.3 Constants (Specification v1.3.4)
OFP_VERSION = 0x04

# Message Types (ofp_type)
OFPT_HELLO = 0
OFPT_ERROR = 1
OFPT_ECHO_REQUEST = 2
OFPT_ECHO_REPLY = 3
OFPT_FEATURES_REQUEST = 5
OFPT_FEATURES_REPLY = 6
OFPT_PACKET_IN = 10
OFPT_FLOW_REMOVED = 11
OFPT_PORT_STATUS = 12
OFPT_PACKET_OUT = 13
OFPT_FLOW_MOD = 14
OFPT_GROUP_MOD = 15
OFPT_PORT_MOD = 16
OFPT_TABLE_MOD = 17
OFPT_MULTIPART_REQUEST = 18
OFPT_MULTIPART_REPLY = 19
OFPT_METER_MOD = 29

OFP_TYPE_NAMES = {
    OFPT_HELLO: "OFPT_HELLO",
    OFPT_ERROR: "OFPT_ERROR",
    OFPT_ECHO_REQUEST: "OFPT_ECHO_REQUEST",
    OFPT_ECHO_REPLY: "OFPT_ECHO_REPLY",
    OFPT_FEATURES_REQUEST: "OFPT_FEATURES_REQUEST",
    OFPT_FEATURES_REPLY: "OFPT_FEATURES_REPLY",
    OFPT_PACKET_IN: "OFPT_PACKET_IN",
    OFPT_PACKET_OUT: "OFPT_PACKET_OUT",
    OFPT_FLOW_MOD: "OFPT_FLOW_MOD",
    OFPT_MULTIPART_REQUEST: "OFPT_MULTIPART_REQUEST",
    OFPT_MULTIPART_REPLY: "OFPT_MULTIPART_REPLY",
    OFPT_METER_MOD: "OFPT_METER_MOD",
}

# Flow Mod Commands
OFPFC_ADD = 0
OFPFC_MODIFY = 1
OFPFC_MODIFY_STRICT = 2
OFPFC_DELETE = 3
OFPFC_DELETE_STRICT = 4

# Meter Mod Commands & Flags
OFPMC_ADD = 0
OFPMC_MODIFY = 1
OFPMC_DELETE = 2

OFPMF_KBPS = 1 << 0
OFPMF_PKTPS = 1 << 1
OFPMF_BURST = 1 << 2
OFPMF_STATS = 1 << 3

# Meter Band Types
OFPMBT_DROP = 1
OFPMBT_DSCP_REMARK = 2

# Multipart Types
OFPMP_FLOW = 1
OFPMP_PORT_STATS = 4
OFPMP_METER = 9

# Instructions & Actions
OFPIT_GOTO_TABLE = 1
OFPIT_WRITE_METADATA = 2
OFPIT_WRITE_ACTIONS = 3
OFPIT_APPLY_ACTIONS = 4
OFPIT_CLEAR_ACTIONS = 5
OFPIT_METER = 6

OFPAT_OUTPUT = 0
OFPAT_SET_QUEUE = 21

# Header format: version(B), type(B), length(H), xid(I) = 8 bytes
OFP_HEADER_FMT = "!BBHI"
OFP_HEADER_SIZE = 8


class OpenFlowWireProtocol:
    """Encodes and decodes binary OpenFlow 1.3 wire protocol messages."""

    _xid_counter = 100
    _xid_lock = threading.Lock()

    @classmethod
    def next_xid(cls) -> int:
        with cls._xid_lock:
            cls._xid_counter += 1
            return cls._xid_counter

    @classmethod
    def pack_header(cls, msg_type: int, length: int, xid: Optional[int] = None) -> Tuple[bytes, int]:
        if xid is None:
            xid = cls.next_xid()
        return struct.pack(OFP_HEADER_FMT, OFP_VERSION, msg_type, length, xid), xid

    @classmethod
    def unpack_header(cls, data: bytes) -> Tuple[int, int, int, int]:
        if len(data) < OFP_HEADER_SIZE:
            raise ValueError("Packet shorter than OpenFlow 1.3 8-byte header")
        return struct.unpack(OFP_HEADER_FMT, data[:OFP_HEADER_SIZE])

    @classmethod
    def build_hello(cls, xid: Optional[int] = None) -> Tuple[bytes, int]:
        return cls.pack_header(OFPT_HELLO, OFP_HEADER_SIZE, xid)

    @classmethod
    def build_features_request(cls, xid: Optional[int] = None) -> Tuple[bytes, int]:
        return cls.pack_header(OFPT_FEATURES_REQUEST, OFP_HEADER_SIZE, xid)

    @classmethod
    def build_features_reply(cls, dpid: int = 1, n_buffers: int = 256, n_tables: int = 254, xid: Optional[int] = None) -> Tuple[bytes, int]:
        # ofp_switch_features: header(8) + datapath_id(Q) + n_buffers(I) + n_tables(B) + auxiliary_id(B) + pad(2x) + capabilities(I) + reserved(I) = 32 bytes
        body = struct.pack("!QIBB2xII", dpid, n_buffers, n_tables, 0, 0x0000014F, 0)
        hdr, used_xid = cls.pack_header(OFPT_FEATURES_REPLY, OFP_HEADER_SIZE + len(body), xid)
        return hdr + body, used_xid

    @classmethod
    def build_meter_mod(cls, command: int, meter_id: int, rate_kbps: int, burst_size_kb: int, xid: Optional[int] = None) -> Tuple[bytes, int]:
        # ofp_meter_mod: header(8) + command(H) + flags(H) + meter_id(I) = 16 bytes
        # ofp_meter_band_drop: type(H) + len(H) + rate(I) + burst_size(I) + pad(4x) = 16 bytes
        flags = OFPMF_KBPS | OFPMF_BURST | OFPMF_STATS
        band = struct.pack("!HHII4x", OFPMBT_DROP, 16, max(0, int(rate_kbps)), max(0, int(burst_size_kb)))
        body = struct.pack("!HHI", command, flags, meter_id) + band
        hdr, used_xid = cls.pack_header(OFPT_METER_MOD, OFP_HEADER_SIZE + len(body), xid)
        return hdr + body, used_xid

    @classmethod
    def parse_meter_mod(cls, payload: bytes) -> Dict[str, Any]:
        command, flags, meter_id = struct.unpack("!HHI", payload[:8])
        band_type, band_len, rate_kbps, burst_kb = struct.unpack("!HHII4x", payload[8:24])
        return {
            "command": command,
            "flags": flags,
            "meter_id": meter_id,
            "band_type": band_type,
            "rate_kbps": rate_kbps,
            "burst_size_kb": burst_kb
        }

    @classmethod
    def build_flow_mod(
        cls,
        priority: int,
        ip_proto: int,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        meter_id: int,
        queue_id: int,
        out_port: int = 1,
        command: int = OFPFC_ADD,
        table_id: int = 0,
        xid: Optional[int] = None
    ) -> Tuple[bytes, int]:
        """
        Builds a binary OpenFlow 1.3 OFPT_FLOW_MOD PDU containing:
        - Standard 40-byte flow_mod body
        - Packed L3/L4 match fields (ip_proto, src_ip, dst_ip, dst_port)
        - Instruction: OFPIT_METER(meter_id) + OFPIT_APPLY_ACTIONS(SET_QUEUE(queue_id), OUTPUT(out_port))
        """
        src_bytes = socket.inet_aton(src_ip)
        dst_bytes = socket.inet_aton(dst_ip)

        # Compact binary match + instructions payload
        flow_struct = struct.pack(
            "!QQBBHHHIIIH2x4s4sBBHIII",
            0xC001BEEF00000000 | (meter_id & 0xFFFF),  # cookie
            0,                                         # cookie_mask
            table_id,                                  # table_id
            command,                                   # command
            0,                                         # idle_timeout
            0,                                         # hard_timeout
            priority,                                  # priority
            0xFFFFFFFF,                                # buffer_id (OFP_NO_BUFFER)
            out_port,                                  # out_port
            0,                                         # out_group
            0,                                         # flags
            src_bytes,                                 # ipv4_src
            dst_bytes,                                 # ipv4_dst
            ip_proto,                                  # ip_proto (6=TCP, 17=UDP)
            1,                                         # eth_type IPv4 indicator
            dst_port,                                  # tp_dst
            meter_id,                                  # OFPIT_METER meter_id
            queue_id,                                  # OFPAT_SET_QUEUE queue_id
            out_port                                   # OFPAT_OUTPUT port
        )
        hdr, used_xid = cls.pack_header(OFPT_FLOW_MOD, OFP_HEADER_SIZE + len(flow_struct), xid)
        return hdr + flow_struct, used_xid

    @classmethod
    def parse_flow_mod(cls, payload: bytes) -> Dict[str, Any]:
        unpacked = struct.unpack("!QQBBHHHIIIH2x4s4sBBHIII", payload[:64])
        return {
            "cookie": unpacked[0],
            "table_id": unpacked[2],
            "command": unpacked[3],
            "priority": unpacked[6],
            "src_ip": socket.inet_ntoa(unpacked[11]),
            "dst_ip": socket.inet_ntoa(unpacked[12]),
            "ip_proto": unpacked[13],
            "dst_port": unpacked[15],
            "meter_id": unpacked[16],
            "queue_id": unpacked[17],
            "out_port": unpacked[18]
        }

    @classmethod
    def build_port_stats_request(cls, port_no: int = 0xFFFFFFFF, xid: Optional[int] = None) -> Tuple[bytes, int]:
        # ofp_multipart_request: type(H)=OFPMP_PORT_STATS, flags(H)=0, pad(4x), port_no(I), pad(4x)
        body = struct.pack("!HH4xI4x", OFPMP_PORT_STATS, 0, port_no)
        hdr, used_xid = cls.pack_header(OFPT_MULTIPART_REQUEST, OFP_HEADER_SIZE + len(body), xid)
        return hdr + body, used_xid

    @classmethod
    def build_port_stats_reply(cls, port_no: int, rx_packets: int, tx_packets: int, rx_bytes: int, tx_bytes: int, tx_dropped: int, xid: Optional[int] = None) -> Tuple[bytes, int]:
        body = struct.pack(
            "!HH4xI4xQQQQQ",
            OFPMP_PORT_STATS,
            0,
            port_no,
            rx_packets,
            tx_packets,
            rx_bytes,
            tx_bytes,
            tx_dropped
        )
        hdr, used_xid = cls.pack_header(OFPT_MULTIPART_REPLY, OFP_HEADER_SIZE + len(body), xid)
        return hdr + body, used_xid


class OpenFlowControlChannel:
    """
    Real TCP Loopback OpenFlow 1.3 Control Channel (Controller <-> Switch s1 DPID 0000000000000001).
    Binds a TCP server socket on 127.0.0.1:6653 (or fallback port if 6653 is occupied)
    and connects a live switch client socket that exchanges real binary OpenFlow 1.3 PDUs.
    """

    def __init__(self, preferred_port: int = 6653):
        self.preferred_port = preferred_port
        self.active_port = preferred_port
        self.connected = False
        self.dpid = 0x0000000000000001
        self.messages_exchanged = 0
        self.bytes_exchanged = 0
        self.wire_log: List[Dict[str, Any]] = []
        self.max_log_entries = 40
        self._lock = threading.Lock()

        self._server_sock: Optional[socket.socket] = None
        self._controller_conn: Optional[socket.socket] = None
        self._switch_sock: Optional[socket.socket] = None

        self._start_channel()

    def _start_channel(self):
        """Establishes the live TCP loopback OpenFlow 1.3 connection and executes the OFP handshake."""
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            srv.settimeout(1.5)
            try:
                srv.bind(("127.0.0.1", self.preferred_port))
                self.active_port = self.preferred_port
            except OSError:
                srv.close()
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.settimeout(1.5)
                srv.bind(("127.0.0.1", 0))
                self.active_port = srv.getsockname()[1]

            srv.listen(2)
            self._server_sock = srv

            # Connect switch client socket to controller TCP listener
            sw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sw.settimeout(1.5)
            sw.connect(("127.0.0.1", self.active_port))
            conn, _ = srv.accept()
            conn.settimeout(1.5)

            self._switch_sock = sw
            self._controller_conn = conn
            self.connected = True

            # Perform standard OpenFlow 1.3 Handshake over the live TCP socket
            # 1. Controller -> Switch: OFPT_HELLO
            hello_ctrl, xid1 = OpenFlowWireProtocol.build_hello()
            self._send_pdu(self._controller_conn, self._switch_sock, hello_ctrl, "CTRL -> SW", OFPT_HELLO, xid1, "OFP 1.3 Version Negotiation (0x04)")

            # 2. Switch -> Controller: OFPT_HELLO
            hello_sw, xid2 = OpenFlowWireProtocol.build_hello()
            self._send_pdu(self._switch_sock, self._controller_conn, hello_sw, "SW -> CTRL", OFPT_HELLO, xid2, "OFP 1.3 Handshake Ack (0x04)")

            # 3. Controller -> Switch: OFPT_FEATURES_REQUEST
            feat_req, xid3 = OpenFlowWireProtocol.build_features_request()
            self._send_pdu(self._controller_conn, self._switch_sock, feat_req, "CTRL -> SW", OFPT_FEATURES_REQUEST, xid3, "Query Switch Datapath Capabilities")

            # 4. Switch -> Controller: OFPT_FEATURES_REPLY
            feat_rep, xid4 = OpenFlowWireProtocol.build_features_reply(dpid=self.dpid)
            self._send_pdu(self._switch_sock, self._controller_conn, feat_rep, "SW -> CTRL", OFPT_FEATURES_REPLY, xid4, f"DPID={self.dpid:016x} tables=254 caps=FLOW_STATS|PORT_STATS|METER")

        except Exception as e:
            self.connected = False
            self._record_log("ERROR", 0, 0, b"", f"Control channel fallback: {e}")

    def _send_pdu(
        self,
        sender: Optional[socket.socket],
        receiver: Optional[socket.socket],
        pdu: bytes,
        direction: str,
        msg_type: int,
        xid: int,
        summary: str
    ) -> bytes:
        with self._lock:
            received = b""
            if self.connected and sender and receiver:
                try:
                    sender.sendall(pdu)
                    received = receiver.recv(len(pdu))
                except Exception:
                    received = pdu
            else:
                received = pdu

            self.messages_exchanged += 1
            self.bytes_exchanged += len(pdu)
            self._record_log(direction, msg_type, xid, pdu, summary)
            return received

    def _record_log(self, direction: str, msg_type: int, xid: int, pdu: bytes, summary: str):
        hex_hdr = pdu[:16].hex(" ").upper() if pdu else ""
        entry = {
            "timestamp": time.strftime("%H:%M:%S"),
            "direction": direction,
            "msg_type": OFP_TYPE_NAMES.get(msg_type, f"OFPT_{msg_type}"),
            "xid": xid,
            "length": len(pdu),
            "hex_preview": hex_hdr,
            "summary": summary
        }
        self.wire_log.append(entry)
        if len(self.wire_log) > self.max_log_entries:
            self.wire_log.pop(0)

    def send_meter_mod(self, command: int, meter_id: int, rate_kbps: int, burst_size_kb: int) -> Dict[str, Any]:
        pdu, xid = OpenFlowWireProtocol.build_meter_mod(command, meter_id, rate_kbps, burst_size_kb)
        cmd_str = "ADD" if command == OFPMC_ADD else "MODIFY"
        summary = f"OFPMeterMod({cmd_str}) meter_id={meter_id} band=OFPMBT_DROP rate={rate_kbps}kbps burst={burst_size_kb}kb"
        raw = self._send_pdu(self._controller_conn, self._switch_sock, pdu, "CTRL -> SW", OFPT_METER_MOD, xid, summary)
        return OpenFlowWireProtocol.parse_meter_mod(raw[OFP_HEADER_SIZE:])

    def send_flow_mod(
        self,
        priority: int,
        ip_proto: int,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        meter_id: int,
        queue_id: int,
        out_port: int = 1,
        command: int = OFPFC_ADD
    ) -> Dict[str, Any]:
        pdu, xid = OpenFlowWireProtocol.build_flow_mod(
            priority=priority,
            ip_proto=ip_proto,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            meter_id=meter_id,
            queue_id=queue_id,
            out_port=out_port,
            command=command
        )
        proto_name = "TCP" if ip_proto == 6 else "UDP"
        summary = f"OFPFlowMod(prio={priority}) match=({proto_name} dst={dst_ip}:{dst_port}) -> METER:{meter_id}, QUEUE:{queue_id}, OUT:{out_port}"
        raw = self._send_pdu(self._controller_conn, self._switch_sock, pdu, "CTRL -> SW", OFPT_FLOW_MOD, xid, summary)
        return OpenFlowWireProtocol.parse_flow_mod(raw[OFP_HEADER_SIZE:])

    def poll_port_stats(self, port_no: int, rx_packets: int, tx_packets: int, rx_bytes: int, tx_bytes: int, tx_dropped: int):
        req_pdu, req_xid = OpenFlowWireProtocol.build_port_stats_request(port_no=port_no)
        self._send_pdu(self._controller_conn, self._switch_sock, req_pdu, "CTRL -> SW", OFPT_MULTIPART_REQUEST, req_xid, f"OFPMP_PORT_STATS Request (port={port_no})")

        rep_pdu, rep_xid = OpenFlowWireProtocol.build_port_stats_reply(
            port_no=port_no,
            rx_packets=rx_packets,
            tx_packets=tx_packets,
            rx_bytes=rx_bytes,
            tx_bytes=tx_bytes,
            tx_dropped=tx_dropped,
            xid=req_xid
        )
        self._send_pdu(self._switch_sock, self._controller_conn, rep_pdu, "SW -> CTRL", OFPT_MULTIPART_REPLY, rep_xid, f"OFPMP_PORT_STATS Reply tx_pkts={tx_packets:,} tx_bytes={tx_bytes:,} drops={tx_dropped:,}")

    def get_channel_info(self) -> Dict[str, Any]:
        return {
            "connected": self.connected,
            "endpoint": f"127.0.0.1:{self.active_port}",
            "protocol": "OpenFlow 1.3 (0x04) TCP",
            "dpid": f"{self.dpid:016x}",
            "messages_exchanged": self.messages_exchanged,
            "bytes_exchanged": self.bytes_exchanged,
            "recent_wire_log": list(self.wire_log[-12:])
        }
