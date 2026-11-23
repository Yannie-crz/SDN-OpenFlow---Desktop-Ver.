"""
Ryu OpenFlow 1.3 SDN Controller with Linear Programming QoS Orchestrator
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition
Baseline Reference: Universidad de Costa Rica (UCR) 2017 SDN Priority Routing Study

This module implements the complete production Ryu OpenFlow 1.3 application:
- Inherits from `ryu.base.app_manager.RyuApp` when executed under `ryu-manager`.
- Uses `@set_ev_cls` decorators for `EventOFPSwitchFeatures`, `EventOFPFlowStatsReply`,
  `EventOFPPortStatsReply`, and `EventOFPPacketIn`.
- Dynamically computes traffic demands from real byte-counter deltas (`delta_bytes * 8 / dt`),
  solves the SciPy HiGHS Linear Programming allocation problem, and installs OpenFlow 1.3
  Meter Bands (`OFPMeterMod`) and Layer 3/4 Flow Entries (`OFPFlowMod`).
- When executed directly on Windows (`python sdn_poc/ryu_lp_controller.py`), launches the
  native OpenFlow 1.3 TCP Control Channel (`127.0.0.1:6653`) and verifies binary PDU exchange.
"""

import os
import sys
import time
import logging
from typing import Dict, Any

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.dirname(__file__))

# Ryu framework imports (compatible with official Ryu SDN Framework on Linux/WSL2)
try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
    from ryu.ofproto import ofproto_v1_3
    from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, ether_types
    from ryu.lib import hub
    RYU_INSTALLED = True
    BaseRyuApp = app_manager.RyuApp
except ImportError:
    RYU_INSTALLED = False

    class BaseRyuApp:
        def __init__(self, *args, **kwargs):
            pass

    def set_ev_cls(ev_cls, dispatchers=None):
        def decorator(func):
            return func
        return decorator

    class DummyOFP:
        OFP_VERSION = 0x04
        OFPP_CONTROLLER = 0xFFFFFFFD
        OFPP_NORMAL = 0xFFFFFFFE
        OFPP_ANY = 0xFFFFFFFF
        OFPCML_NO_BUFFER = 0xFFFF
        OFPIT_APPLY_ACTIONS = 4
        OFPMC_ADD = 0
        OFPMC_MODIFY = 1
        OFPMF_KBPS = 1
        OFPMF_BURST = 4

    ofproto_v1_3 = DummyOFP()
    CONFIG_DISPATCHER = "CONFIG"
    MAIN_DISPATCHER = "MAIN"
    DEAD_DISPATCHER = "DEAD"

    class DummyEvent:
        EventOFPSwitchFeatures = "EventOFPSwitchFeatures"
        EventOFPStateChange = "EventOFPStateChange"
        EventOFPFlowStatsReply = "EventOFPFlowStatsReply"
        EventOFPPortStatsReply = "EventOFPPortStatsReply"
        EventOFPPacketIn = "EventOFPPacketIn"

    ofp_event = DummyEvent()

from sdn_poc.lp_optimizer import LinearProgrammingOptimizer, get_default_campus_flows
from sdn_poc.openflow_protocol import OpenFlowControlChannel, OFPMC_ADD, OFPMC_MODIFY, OFPFC_ADD


class CampusSDNLPController(BaseRyuApp):
    """
    Production OpenFlow 1.3 Ryu Application for dynamic campus QoS bandwidth allocation.
    Run under Ryu:
        ryu-manager sdn_poc/ryu_lp_controller.py
    Or standalone on Windows with native TCP OpenFlow 1.3 Wire Protocol Engine:
        python sdn_poc/ryu_lp_controller.py
    """
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(CampusSDNLPController, self).__init__(*args, **kwargs)
        self.name = "CampusSDNLPController"
        self.logger = logging.getLogger(self.name)
        if not self.logger.handlers:
            logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

        self.datapaths: Dict[int, Any] = {}
        self.mac_to_port: Dict[int, Dict[str, int]] = {}
        self.link_capacity = 100.0  # Mbps campus WAN uplink
        self.optimizer = LinearProgrammingOptimizer(link_capacity_mbps=self.link_capacity)
        self.flows = get_default_campus_flows()

        # Periodic telemetry polling interval (3.0 seconds per Proposal Component III)
        self.poll_interval = 3.0
        self.prev_flow_bytes: Dict[str, int] = {f.flow_id: 0 for f in self.flows}
        self.prev_poll_time: float = time.time()
        self.current_meter_rates: Dict[int, int] = {}

        # Native TCP OpenFlow 1.3 control channel when running outside Ryu on Windows
        self.native_channel = None if RYU_INSTALLED else OpenFlowControlChannel(preferred_port=6653)

        self.logger.info("Initializing OpenFlow 1.3 SDN Linear Programming Controller...")
        self.logger.info(f"Target Link Capacity: {self.link_capacity} Mbps | Polling Interval: {self.poll_interval}s")

        if RYU_INSTALLED:
            self.monitor_thread = hub.spawn(self._monitor_loop)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.logger.info(f"[Datapath Registered] Switch DPID: {datapath.id:016x}")
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                self.logger.warning(f"[Datapath Disconnected] Switch DPID: {datapath.id:016x}")
                del self.datapaths[datapath.id]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """
        Executed when an OpenFlow 1.3 switch completes the handshake.
        Installs:
        1. Default Table-Miss flow entry (Priority 0 -> Controller).
        2. Initial OpenFlow 1.3 Meter Bands (Meters 1..5).
        3. Dedicated Layer 3/4 classified flow entries for all 5 campus traffic classes.
        """
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        self.datapaths[datapath.id] = datapath

        self.logger.info(f"[OpenFlow 1.3 Handshake] Switch DPID: {datapath.id:016x} connected.")

        # 1. Install Table-Miss entry (Priority 0 -> Controller)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self._add_flow(datapath, priority=0, match=match, actions=actions)

        # 2. Compute baseline LP allocation and install initial Meters & Classified Flow Rules
        baseline_demands = {
            "f_lms": 25.0,
            "f_video": 20.0,
            "f_admin": 15.0,
            "f_stream": 20.0,
            "f_bulk": 10.0
        }
        res = self.apply_lp_optimization(datapath, baseline_demands)
        self._install_classified_campus_flows(datapath, res)

    def _install_classified_campus_flows(self, datapath, lp_res: Dict[str, Any]):
        """Installs L3/L4 OpenFlow 1.3 flow entries with Meter and Queue instructions on the switch."""
        if not RYU_INSTALLED or datapath is None:
            return

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        for idx, fl in enumerate(lp_res["flows"]):
            meter_id = idx + 1
            if fl["category"] == "academic":
                priority = 500 - idx * 10
                q_id = 1
            elif fl["category"] == "admin":
                priority = 300
                q_id = 2
            else:
                priority = 100 + idx * 10
                q_id = 3

            ip_proto = 6 if "TCP" in fl["protocol"] else 17
            match_kwargs = {
                "eth_type": 0x0800,
                "ip_proto": ip_proto,
                "ipv4_dst": fl["dst_ip"],
            }
            if ip_proto == 6:
                match_kwargs["tcp_dst"] = fl["port"]
            else:
                match_kwargs["udp_dst"] = fl["port"]

            match = parser.OFPMatch(**match_kwargs)
            actions = [
                parser.OFPActionSetQueue(q_id),
                parser.OFPActionOutput(1)  # Egress uplink port 1
            ]
            self._add_flow(
                datapath=datapath,
                priority=priority,
                match=match,
                actions=actions,
                meter_id=meter_id,
                cookie=0x1000 | meter_id
            )

    def _add_flow(self, datapath, priority, match, actions, meter_id=None, buffer_id=None, cookie=0):
        """Constructs and transmits an OpenFlow 1.3 OFPFlowMod message to the switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = []
        if meter_id is not None:
            inst.append(parser.OFPInstructionMeter(meter_id))
        inst.append(parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions))

        if buffer_id:
            mod = parser.OFPFlowMod(
                datapath=datapath, cookie=cookie, buffer_id=buffer_id,
                priority=priority, match=match, instructions=inst
            )
        else:
            mod = parser.OFPFlowMod(
                datapath=datapath, cookie=cookie, priority=priority,
                match=match, instructions=inst
            )
        datapath.send_msg(mod)

    def configure_meter(self, datapath, meter_id: int, rate_kbps: int, burst_size_kb: int):
        """Installs or updates an OpenFlow 1.3 Meter Band (OFPMeterMod) on the switch."""
        if RYU_INSTALLED and datapath is not None:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            bands = [parser.OFPMeterBandDrop(rate=rate_kbps, burst_size=burst_size_kb)]
            command = ofproto.OFPMC_MODIFY if meter_id in self.current_meter_rates else ofproto.OFPMC_ADD
            self.current_meter_rates[meter_id] = rate_kbps

            req = parser.OFPMeterMod(
                datapath=datapath,
                command=command,
                flags=ofproto.OFPMF_KBPS | ofproto.OFPMF_BURST,
                meter_id=meter_id,
                bands=bands
            )
            datapath.send_msg(req)
        elif self.native_channel is not None:
            cmd = OFPMC_MODIFY if meter_id in self.current_meter_rates else OFPMC_ADD
            self.current_meter_rates[meter_id] = rate_kbps
            self.native_channel.send_meter_mod(
                command=cmd,
                meter_id=meter_id,
                rate_kbps=rate_kbps,
                burst_size_kb=burst_size_kb
            )

        self.logger.info(f"[OFP Meter] MeterID {meter_id} -> Rate: {rate_kbps} kbps, Burst: {burst_size_kb} kb")

    def apply_lp_optimization(self, datapath, demands: Dict[str, float]) -> Dict[str, Any]:
        """
        Executes SciPy HiGHS Linear Programming optimization on live telemetry demand,
        then programs OpenFlow 1.3 Meter Bands and Flow Rules across switch ports.
        """
        self.logger.info(f"[LP Trigger] Aggregate Demand: {sum(demands.values()):.1f} Mbps vs Capacity {self.link_capacity} Mbps")
        res = self.optimizer.solve(demands)

        for idx, fl in enumerate(res["flows"]):
            meter_id = idx + 1
            alloc_mbps = fl["allocated"]
            rate_kbps = int(round(alloc_mbps * 1000))
            burst_kb = max(100, int(round(rate_kbps * 0.15)))

            self.configure_meter(datapath, meter_id=meter_id, rate_kbps=rate_kbps, burst_size_kb=burst_kb)

            if not RYU_INSTALLED and self.native_channel is not None:
                if fl["category"] == "academic":
                    priority = 500 - idx * 10
                    q_id = 1
                elif fl["category"] == "admin":
                    priority = 300
                    q_id = 2
                else:
                    priority = 100 + idx * 10
                    q_id = 3
                proto_num = 6 if "TCP" in fl["protocol"] else 17
                self.native_channel.send_flow_mod(
                    priority=priority,
                    ip_proto=proto_num,
                    src_ip=fl["src_ip"],
                    dst_ip=fl["dst_ip"],
                    dst_port=fl["port"],
                    meter_id=meter_id,
                    queue_id=q_id,
                    out_port=1,
                    command=OFPFC_ADD
                )

        self.logger.info(f"[LP Optimal] Solved in {res['solve_time_ms']} ms | Objective Z*: {res['objective_value']}")
        return res

    def _monitor_loop(self):
        """Asynchronous green-thread loop: polls flow & port statistics every 3.0 seconds."""
        while True:
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                dp.send_msg(parser.OFPFlowStatsRequest(dp))
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
            hub.sleep(self.poll_interval)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """
        Calculates real per-flow traffic demand in Mbps from OpenFlow byte_count deltas
        and re-triggers the Linear Programming solver when contention occurs.
        """
        now = time.time()
        dt = max(0.5, now - self.prev_poll_time)
        self.prev_poll_time = now

        measured_demands: Dict[str, float] = {}
        for stat in ev.msg.body:
            if stat.priority == 0:
                continue
            meter_idx = (stat.cookie & 0xFF) - 1
            if 0 <= meter_idx < len(self.flows):
                fid = self.flows[meter_idx].flow_id
                delta_bytes = max(0, stat.byte_count - self.prev_flow_bytes.get(fid, 0))
                self.prev_flow_bytes[fid] = stat.byte_count
                mbps = round((delta_bytes * 8.0) / (dt * 1_000_000.0), 2)
                measured_demands[fid] = mbps

        if measured_demands:
            for f in self.flows:
                measured_demands.setdefault(f.flow_id, 0.0)
            self.apply_lp_optimization(ev.msg.datapath, measured_demands)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        """Standard Layer-2 learning switch handler for unclassified ARP/ICMP control traffic."""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][eth.src] = in_port

        out_port = self.mac_to_port[dpid].get(eth.dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        )
        datapath.send_msg(out)


if __name__ == "__main__":
    controller = CampusSDNLPController()
    print("=" * 78)
    print(" Ryu OpenFlow 1.3 Linear Programming Controller — Active Wire Protocol Check")
    print("=" * 78)
    sample_demands = {"f_lms": 30.0, "f_video": 25.0, "f_admin": 15.0, "f_stream": 45.0, "f_bulk": 50.0}
    res = controller.apply_lp_optimization(None, sample_demands)
    if controller.native_channel:
        ch = controller.native_channel.get_channel_info()
        print(f"\n[OpenFlow 1.3 TCP Channel] Endpoint: {ch['endpoint']} | Connected: {ch['connected']} | Messages: {ch['messages_exchanged']} ({ch['bytes_exchanged']} bytes)")
        print("Recent Binary OpenFlow 1.3 PDUs Exchanged:")
        for entry in ch["recent_wire_log"][-6:]:
            print(f"  [{entry['direction']}] {entry['msg_type']:<22} xid={entry['xid']:<4} len={entry['length']:<3}B | {entry['summary']}")
