import json
import os
import tempfile
import unittest

from sdn_poc.lp_optimizer import LinearProgrammingOptimizer
from sdn_poc.openflow_protocol import (
    OpenFlowWireProtocol,
    OFP_HEADER_SIZE,
    OFP_VERSION,
    OFPT_HELLO,
    OFPT_FEATURES_REPLY,
    OFPT_METER_MOD,
    OFPT_FLOW_MOD,
    OFPMC_ADD,
    OFPFC_ADD,
)
from sdn_poc.state_store import ControllerStateStore
from sdn_poc.live_network_engine import LiveHostNetworkEngine
from sdn_poc.hotspot_shaper import DeviceTokenBucket, HotspotWinDivertShaper


class TestLinearProgrammingOptimizer(unittest.TestCase):
    def test_congested_allocation_respects_capacity_and_sla(self):
        opt = LinearProgrammingOptimizer(link_capacity_mbps=100.0)
        demands = {
            "f_lms": 30.0,
            "f_video": 25.0,
            "f_admin": 15.0,
            "f_stream": 45.0,
            "f_bulk": 50.0,
        }
        res = opt.solve(demands)
        self.assertTrue(res["success"])
        self.assertTrue(res["is_congested"])
        self.assertLessEqual(res["total_allocated_mbps"], 100.01)

        by_id = {f["flow_id"]: f["allocated"] for f in res["flows"]}
        self.assertGreaterEqual(by_id["f_lms"], 25.0)
        self.assertGreaterEqual(by_id["f_video"], 20.0)
        self.assertGreaterEqual(by_id["f_admin"], 15.0)
        self.assertLessEqual(by_id["f_stream"], 20.0)
        self.assertLessEqual(by_id["f_bulk"], 10.0)

    def test_capacity_scaling_10mbps(self):
        opt = LinearProgrammingOptimizer(link_capacity_mbps=10.0)
        demands = {
            "f_lms": 3.0,
            "f_video": 2.5,
            "f_admin": 1.5,
            "f_stream": 5.0,
            "f_bulk": 5.0,
        }
        res = opt.solve(demands)
        self.assertTrue(res["success"])
        self.assertLessEqual(res["total_allocated_mbps"], 10.01)
        by_id = {f["flow_id"]: f["allocated"] for f in res["flows"]}
        self.assertGreaterEqual(by_id["f_lms"], 2.5)
        self.assertLessEqual(by_id["f_bulk"], 1.0)

    def test_zero_demand(self):
        opt = LinearProgrammingOptimizer(link_capacity_mbps=10.0)
        res = opt.solve({"f_lms": 0.0, "f_video": 0.0, "f_admin": 0.0, "f_stream": 0.0, "f_bulk": 0.0})
        self.assertTrue(res["success"])
        self.assertEqual(res["total_allocated_mbps"], 0.0)


class TestOpenFlowWireProtocol(unittest.TestCase):
    def test_hello_header_roundtrip(self):
        pdu, xid = OpenFlowWireProtocol.build_hello()
        ver, mtype, length, rx_xid = OpenFlowWireProtocol.unpack_header(pdu)
        self.assertEqual(ver, OFP_VERSION)
        self.assertEqual(mtype, OFPT_HELLO)
        self.assertEqual(length, OFP_HEADER_SIZE)
        self.assertEqual(rx_xid, xid)

    def test_meter_mod_roundtrip(self):
        pdu, xid = OpenFlowWireProtocol.build_meter_mod(OFPMC_ADD, meter_id=4, rate_kbps=2000, burst_size_kb=300)
        ver, mtype, length, rx_xid = OpenFlowWireProtocol.unpack_header(pdu)
        self.assertEqual(mtype, OFPT_METER_MOD)
        self.assertEqual(rx_xid, xid)
        parsed = OpenFlowWireProtocol.parse_meter_mod(pdu[OFP_HEADER_SIZE:])
        self.assertEqual(parsed["meter_id"], 4)
        self.assertEqual(parsed["rate_kbps"], 2000)
        self.assertEqual(parsed["burst_size_kb"], 300)

    def test_flow_mod_roundtrip(self):
        pdu, _ = OpenFlowWireProtocol.build_flow_mod(
            priority=550,
            ip_proto=6,
            src_ip="192.168.137.42",
            dst_ip="10.0.0.10",
            dst_port=443,
            meter_id=1,
            queue_id=1,
            out_port=1,
            command=OFPFC_ADD,
        )
        ver, mtype, _, _ = OpenFlowWireProtocol.unpack_header(pdu)
        self.assertEqual(ver, OFP_VERSION)
        self.assertEqual(mtype, OFPT_FLOW_MOD)
        parsed = OpenFlowWireProtocol.parse_flow_mod(pdu[OFP_HEADER_SIZE:])
        self.assertEqual(parsed["priority"], 550)
        self.assertEqual(parsed["src_ip"], "192.168.137.42")
        self.assertEqual(parsed["dst_ip"], "10.0.0.10")
        self.assertEqual(parsed["dst_port"], 443)
        self.assertEqual(parsed["meter_id"], 1)
        self.assertEqual(parsed["queue_id"], 1)

    def test_features_reply_header(self):
        pdu, _ = OpenFlowWireProtocol.build_features_reply(dpid=1)
        ver, mtype, length, _ = OpenFlowWireProtocol.unpack_header(pdu)
        self.assertEqual(ver, OFP_VERSION)
        self.assertEqual(mtype, OFPT_FEATURES_REPLY)
        self.assertEqual(length, len(pdu))


class TestStateStoreAndValidation(unittest.TestCase):
    def test_state_store_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "state.json")
            store1 = ControllerStateStore(path=path)
            store1.update(
                mode="TRADITIONAL_FIFO",
                link_capacity_mbps=25.0,
                custom_device_labels={"AA:BB:CC:DD:EE:FF": "My Phone"},
                device_policies={"192.168.137.15": "f_stream"},
            )

            store2 = ControllerStateStore(path=path)
            loaded = store2.get_all()
            self.assertEqual(loaded["mode"], "TRADITIONAL_FIFO")
            self.assertEqual(loaded["link_capacity_mbps"], 25.0)
            self.assertEqual(loaded["custom_device_labels"]["AA:BB:CC:DD:EE:FF"], "My Phone")
            self.assertEqual(loaded["device_policies"]["192.168.137.15"], "f_stream")

    def test_ipv4_validation_blocks_injection(self):
        self.assertEqual(LiveHostNetworkEngine.validate_ipv4("192.168.137.25"), "192.168.137.25")
        self.assertIsNone(LiveHostNetworkEngine.validate_ipv4("192.168.1.1; calc.exe"))
        self.assertIsNone(LiveHostNetworkEngine.validate_ipv4("192.168.1.1' && whoami"))
        self.assertIsNone(LiveHostNetworkEngine.validate_ipv4(""))
        self.assertIsNone(LiveHostNetworkEngine.validate_ipv4("999.999.999.999"))


class TestFlaskAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sdn_poc import app as sdn_app
        cls.sdn_app = sdn_app
        cls.client = sdn_app.app.test_client()

    def test_invalid_ip_rejected_with_400(self):
        resp = self.client.post(
            "/api/set_device_policy",
            data=json.dumps({"ip": "192.168.1.1; echo pwned", "policy": "BLOCK"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 400)
        body = resp.get_json()
        self.assertFalse(body["success"])

    def test_export_telemetry_json_and_csv(self):
        resp_json = self.client.get("/api/export_telemetry?format=json")
        self.assertEqual(resp_json.status_code, 200)
        parsed = json.loads(resp_json.data.decode("utf-8"))
        self.assertTrue(parsed["success"])
        self.assertIn("flow_table", parsed)
        self.assertIn("meter_table", parsed)

        resp_csv = self.client.get("/api/export_telemetry?format=csv")
        self.assertEqual(resp_csv.status_code, 200)
        csv_text = resp_csv.data.decode("utf-8")
        self.assertIn("table_id,priority,flow_id", csv_text)

    def test_lp_policy_update_and_reset(self):
        resp = self.client.post(
            "/api/set_lp_policy",
            data=json.dumps({"policy": {"f_lms": {"priority_weight": 7.5, "min_guarantee": 30.0}}}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["lp_policy"]["f_lms"]["priority_weight"], 7.5)
        self.assertEqual(data["lp_policy"]["f_lms"]["min_guarantee"], 30.0)
        self.assertTrue(len(data.get("events", [])) > 0)

        resp_reset = self.client.post("/api/reset_lp_policy", data="{}", content_type="application/json")
        self.assertEqual(resp_reset.status_code, 200)
        reset_data = resp_reset.get_json()
        self.assertEqual(reset_data["lp_policy"]["f_lms"]["priority_weight"], 5.0)

    def test_optional_admin_pin_enforcement(self):
        os.environ["SDN_ADMIN_PIN"] = "4242"
        try:
            unauth = self.client.post("/api/set_mode", data=json.dumps({"mode": "SDN_LP"}), content_type="application/json")
            self.assertEqual(unauth.status_code, 401)

            auth = self.client.post(
                "/api/set_mode",
                data=json.dumps({"mode": "SDN_LP"}),
                content_type="application/json",
                headers={"X-SDN-PIN": "4242"},
            )
            self.assertEqual(auth.status_code, 200)
            self.assertTrue(auth.get_json()["pin_protected"])
        finally:
            os.environ.pop("SDN_ADMIN_PIN", None)


class TestHotspotWinDivertShaper(unittest.TestCase):
    def test_block_policy_drops_all_packets(self):
        b = DeviceTokenBucket("192.168.137.42", policy="BLOCK", rate_mbps=0.0)
        for _ in range(10):
            self.assertFalse(b.evaluate_packet(1500, "SDN_LP", now=100.0))
            self.assertFalse(b.evaluate_packet(1500, "TRADITIONAL_FIFO", now=100.0))
        self.assertEqual(b.packets_passed, 0)
        self.assertEqual(b.packets_dropped, 20)

    def test_sdn_token_bucket_polices_excess_while_fifo_passes(self):
        b = DeviceTokenBucket("192.168.137.55", policy="f_bulk", rate_mbps=1.0)
        # Drain initial burst (16384 bytes -> 10 packets of 1500B pass, 11th drops at same timestamp)
        passed = 0
        dropped = 0
        for _ in range(25):
            if b.evaluate_packet(1500, "SDN_LP", now=b.last_refill_ts):
                passed += 1
            else:
                dropped += 1
        self.assertGreater(passed, 0)
        self.assertGreater(dropped, 0)

        # In TRADITIONAL_FIFO mode, no meter cap is applied
        self.assertTrue(b.evaluate_packet(1500, "TRADITIONAL_FIFO", now=b.last_refill_ts))

    def test_shaper_sync_policy_rates(self):
        shaper = HotspotWinDivertShaper(auto_start=False)
        shaper.sync_policy_rates(
            {"192.168.137.10": "f_bulk", "192.168.137.11": "f_lms", "192.168.137.12": "BLOCK"},
            {"f_bulk": 1.0, "f_lms": 5.0},
        )
        st = shaper.get_status()
        self.assertEqual(st["devices"]["192.168.137.10"]["rate_limit_mbps"], 1.0)
        self.assertEqual(st["devices"]["192.168.137.11"]["rate_limit_mbps"], 0.0)
        self.assertEqual(st["devices"]["192.168.137.12"]["policy"], "BLOCK")

    def test_custom_device_rate_cap_overrides_lp_and_api(self):
        shaper = HotspotWinDivertShaper(auto_start=False)
        shaper.set_device_custom_rate("192.168.137.77", 1.5)
        # Re-syncing LP policies must keep the explicit custom cap intact
        shaper.sync_policy_rates({"192.168.137.77": "f_lms"}, {"f_lms": 8.0})
        self.assertEqual(shaper.get_status()["devices"]["192.168.137.77"]["rate_limit_mbps"], 1.5)
        # Clearing with 0 restores auto/uncapped for f_lms
        shaper.set_device_custom_rate("192.168.137.77", 0.0, fallback_policy="f_lms", fallback_rate_mbps=8.0)
        self.assertEqual(shaper.get_status()["devices"]["192.168.137.77"]["rate_limit_mbps"], 0.0)

        from sdn_poc import app as sdn_app
        client = sdn_app.app.test_client()
        r = client.post(
            "/api/set_device_rate",
            data=json.dumps({"ip": "192.168.137.77", "rate_mbps": 2.5}),
            content_type="application/json",
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["device_rate"]["custom_rate_mbps"], 2.5)
        # Clean up test IP from state
        client.post(
            "/api/set_device_rate",
            data=json.dumps({"ip": "192.168.137.77", "rate_mbps": 0}),
            content_type="application/json",
        )


if __name__ == "__main__":
    unittest.main()
