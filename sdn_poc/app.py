"""
Flask Web Application for OpenFlow SDN + Linear Programming PoC Dashboard
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition
"""

import csv
import io
import json
import os
import sys
import time
import webbrowser
from threading import Timer
from flask import Flask, Response, render_template, jsonify, request, send_from_directory

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.dirname(__file__))

try:
    from sdn_poc.network_simulator import NetworkDataPlaneSimulator
except ImportError:
    from network_simulator import NetworkDataPlaneSimulator

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

# Shared network simulator instance (default 10.0 Mbps bottleneck cap for live host Wi-Fi testing, adjustable in UI)
simulator = NetworkDataPlaneSimulator(link_capacity_mbps=10.0)


@app.before_request
def check_optional_admin_pin():
    """
    If SDN_ADMIN_PIN is set in the environment, require header X-SDN-PIN (or JSON 'pin')
    on mutating POST /api/* endpoints to protect shared Wi-Fi/Hotspot deployments.
    """
    required_pin = os.environ.get("SDN_ADMIN_PIN", "").strip()
    if not required_pin:
        return None
    if request.method == "POST" and request.path.startswith("/api/"):
        provided = (request.headers.get("X-SDN-PIN") or "").strip()
        if not provided:
            data = request.get_json(silent=True) or {}
            provided = str(data.get("pin") or "").strip()
        if provided != required_pin:
            return jsonify({"success": False, "error": "Unauthorized: invalid or missing X-SDN-PIN."}), 401
    return None

@app.after_request
def add_cache_headers(response):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        os.path.join(app.root_path, "static"),
        "favicon.ico",
        mimetype="image/vnd.microsoft.icon"
    )


@app.route("/")
def index():
    return render_template("index.html")



def _build_full_status_payload(telemetry=None, extra=None):
    """Constructs the complete synchronized dashboard payload so every endpoint returns full state."""
    with simulator._sim_lock:
        if telemetry is None:
            telemetry = simulator.recompute()
        host_info = (
            simulator.last_host_telemetry
            if simulator.traffic_source == "LIVE_HOST" and simulator.last_host_telemetry
            else simulator.live_host.sample_host_telemetry()
        )
        payload = {
            "success": True,
            "telemetry": telemetry,
            "flow_table": list(simulator.flow_table),
            "meter_table": list(simulator.meter_table),
            "lp_result": dict(simulator.last_lp_result) if simulator.last_lp_result else {},
            "ofp_channel": simulator.ofp_channel.get_channel_info(),
            "dataplane_stats": dict(simulator.last_dataplane_stats) if simulator.last_dataplane_stats else {},
            "live_host": host_info,
            "mode": simulator.mode,
            "traffic_source": simulator.traffic_source,
            "link_capacity_mbps": simulator.link_capacity,
            "demands": dict(simulator.demands),
            "history": list(simulator.history),
            "lp_policy": simulator.optimizer.get_policy_config(),
            "events": list(reversed(simulator.events[-30:])),
            "pin_protected": bool(os.environ.get("SDN_ADMIN_PIN", "").strip())
        }
        if extra:
            payload.update(extra)
        return payload


@app.errorhandler(Exception)
def handle_api_exception(e):
    """Ensures API endpoints always return JSON rather than an HTML error page."""
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500
    raise e


@app.route("/api/status", methods=["GET"])
def get_status():
    """Returns the latest network telemetry tick and switch state."""
    try:
        telemetry = simulator.recompute()
    except Exception as e:
        print(f"[Warning] Telemetry recompute caught error: {e}")
        telemetry = simulator.history[-1] if simulator.history else {}
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/set_mode", methods=["POST"])
def set_mode():
    """Switches operational mode between 'TRADITIONAL_FIFO' and 'SDN_LP'."""
    data = request.get_json() or {}
    new_mode = data.get("mode", "SDN_LP")
    simulator.set_mode(new_mode)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/set_demands", methods=["POST"])
def set_demands():
    """Updates traffic demand values from interactive UI sliders."""
    data = request.get_json() or {}
    demands = data.get("demands", {})
    simulator.set_demands(demands)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/set_scenario", methods=["POST"])
def set_scenario():
    """Loads a preset traffic demand scenario or switches to LIVE_HOST."""
    data = request.get_json() or {}
    scenario = data.get("scenario", "live_host")
    simulator.set_preset_scenario(scenario)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry, {"scenario": scenario}))


@app.route("/api/run_benchmark", methods=["POST"])
def run_benchmark():
    """Executes the 50-trial empirical benchmark and returns statistical results."""
    data = request.get_json() or {}
    trials = int(data.get("trials", 50))
    result = simulator.run_benchmark(trials=trials)
    return jsonify({
        "success": True,
        "benchmark": result
    })


@app.route("/api/live_transfer", methods=["POST"])
def live_transfer():
    """
    Executes a REAL TCP socket payload transfer shaped by the active forwarding policy
    (TRADITIONAL_FIFO vs SDN_LP Token-Bucket Shaper) and returns actual measured wall-clock time & speed.
    """
    data = request.get_json() or {}
    flow_id = data.get("flow_id", "f_lms")
    target_ip = data.get("target_ip")
    payload_kb = int(data.get("payload_kb", 512))

    if target_ip and target_ip in simulator.live_host.device_policies:
        flow_id = simulator.live_host.device_policies[target_ip]

    cap = simulator.link_capacity
    scale = cap / 100.0
    test_demands = {
        "f_lms": max(simulator.demands.get("f_lms", 0.0), round(30.0 * scale, 2)),
        "f_video": max(simulator.demands.get("f_video", 0.0), round(25.0 * scale, 2)),
        "f_admin": max(simulator.demands.get("f_admin", 0.0), round(15.0 * scale, 2)),
        "f_stream": max(simulator.demands.get("f_stream", 0.0), round(45.0 * scale, 2)),
        "f_bulk": max(simulator.demands.get("f_bulk", 0.0), round(50.0 * scale, 2)),
    }

    lp_res = simulator.optimizer.solve(test_demands)
    alloc_map = {fl["flow_id"]: fl["allocated"] for fl in lp_res.get("flows", [])}
    allocated_mbps = 0.0 if flow_id == "BLOCK" else alloc_map.get(flow_id, test_demands.get(flow_id, round(20.0 * scale, 2)))
    demand_mbps = 0.0 if flow_id == "BLOCK" else test_demands.get(flow_id, allocated_mbps)
    total_demand = sum(test_demands.values())
    backlog_bytes = (
        simulator.dataplane.fifo_buffer_occupancy_bytes
        if simulator.mode == "TRADITIONAL_FIFO"
        else simulator.dataplane.priority_queue_bytes.get(3, 0)
    )

    transfer_res = simulator.live_host.execute_real_shaped_transfer(
        flow_id=flow_id,
        payload_size_kb=payload_kb,
        mode=simulator.mode,
        allocated_mbps=allocated_mbps,
        demand_mbps=demand_mbps,
        total_demand_mbps=total_demand,
        current_queue_backlog_bytes=backlog_bytes,
        target_device_ip=target_ip
    )
    if target_ip:
        transfer_res["target_ip"] = target_ip
    with simulator.live_host._lock:
        if flow_id in simulator.live_host.flood_bytes_transferred:
            simulator.live_host.flood_bytes_transferred[flow_id] += transfer_res["bytes_transferred"]

    # Also update the OpenFlow datapath packet & byte counters with the actual transferred TCP payload
    rx_b = transfer_res["bytes_transferred"]
    mtu_pkts = max(1, round(rx_b / 1500))
    dropped_pkts = transfer_res.get("tcp_retransmissions", 0)
    with simulator.dataplane._lock:
        if flow_id in simulator.dataplane.cumulative_matched_packets:
            simulator.dataplane.cumulative_matched_packets[flow_id] += mtu_pkts + dropped_pkts
            simulator.dataplane.cumulative_matched_bytes[flow_id] += rx_b + (dropped_pkts * 1500)
            simulator.dataplane.cumulative_rx_packets[flow_id] += mtu_pkts
            simulator.dataplane.cumulative_rx_bytes[flow_id] += rx_b
            simulator.dataplane.cumulative_dropped_packets[flow_id] += dropped_pkts
            m_id = simulator.dataplane.flow_to_meter_id.get(flow_id)
            if m_id and m_id in simulator.dataplane.meters:
                simulator.dataplane.meters[m_id].packets_in += mtu_pkts + dropped_pkts
                simulator.dataplane.meters[m_id].bytes_in += rx_b + (dropped_pkts * 1500)
                simulator.dataplane.meters[m_id].packets_dropped += dropped_pkts

    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry, {"transfer": transfer_res}))


@app.route("/api/set_capacity", methods=["POST"])
def set_capacity():
    """Updates the bottleneck link capacity (Mbps) and rescales LP constraints."""
    data = request.get_json() or {}
    cap = float(data.get("capacity_mbps", 10.0))
    simulator.set_link_capacity(cap)
    # If live TCP flood is active, rescale the flood stream rates to match the new link capacity
    if simulator.live_host.flood_active:
        scale = simulator.link_capacity / 100.0
        flood_rates = {
            "f_lms": round(30.0 * scale, 2),
            "f_video": round(25.0 * scale, 2),
            "f_admin": round(15.0 * scale, 2),
            "f_stream": round(45.0 * scale, 2),
            "f_bulk": round(50.0 * scale, 2)
        }
        simulator.live_host.set_background_flood(True, target_demands=flood_rates)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/toggle_live_flood", methods=["POST"])
def toggle_live_flood():
    """Starts or stops real concurrent multi-threaded TCP payload streams across the host network stack."""
    data = request.get_json() or {}
    active = bool(data.get("active", not simulator.live_host.flood_active))
    scale = simulator.link_capacity / 100.0
    flood_rates = {
        "f_lms": round(30.0 * scale, 2),
        "f_video": round(25.0 * scale, 2),
        "f_admin": round(15.0 * scale, 2),
        "f_stream": round(45.0 * scale, 2),
        "f_bulk": round(50.0 * scale, 2)
    }
    flood_info = simulator.live_host.set_background_flood(active, target_demands=flood_rates)
    simulator.traffic_source = "LIVE_HOST"
    time.sleep(0.12)
    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry, {"flood": flood_info}))


@app.route("/api/sync_host_traffic", methods=["POST"])
def sync_host_traffic():
    """Switches the controller into continuous LIVE_HOST traffic tracking mode."""
    simulator.set_preset_scenario("live_host")
    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/scan_lan_devices", methods=["POST"])
def scan_lan_devices():
    """Triggers an active parallel Layer-2 SendARP subnet discovery sweep for connected Wi-Fi / LAN devices."""
    devices = simulator.live_host.scan_lan_devices(active_sweep=True, fast_dhcp_range_only=True)
    # Also spawn full /24 sweep in background for any non-standard static IPs
    from threading import Thread
    Thread(target=simulator.live_host.scan_lan_devices, kwargs={"active_sweep": True, "fast_dhcp_range_only": False}, daemon=True).start()
    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry, {
        "lan_devices": devices,
        "lan_devices_count": len(devices)
    }))


@app.route("/api/set_device_policy", methods=["POST"])
def set_device_policy():
    """
    Assigns a connected Wi-Fi / Hotspot device IP to a specific OpenFlow QoS queue/meter or OFPP_DROP block,
    transmits an OpenFlow 1.3 OFPT_FLOW_MOD rule over the control channel for that device IP,
    and triggers Windows Kernel QoS / Firewall enforcement.
    """
    data = request.get_json() or {}
    raw_ip = (data.get("ip") or "").strip()
    policy = (data.get("policy") or "f_lms").strip()

    ip = simulator.live_host.validate_ipv4(raw_ip)
    if not ip:
        return jsonify({
            "success": False,
            "error": "Invalid IPv4 address."
        }), 400

    lp_res = simulator.last_lp_result or simulator.optimizer.solve(simulator.demands)
    alloc_map = {fl["flow_id"]: fl["allocated"] for fl in lp_res.get("flows", [])}
    alloc_mbps = 0.0 if policy == "BLOCK" else alloc_map.get(policy, round(simulator.link_capacity * 0.2, 2))

    simulator.live_host.set_device_qos_policy(ip, policy, alloc_mbps)
    simulator.state_store.update(device_policies=dict(simulator.live_host.device_policies))
    simulator.log_event(
        "alert" if policy == "BLOCK" else "info",
        "Device Policy Updated",
        f"{ip} assigned to {policy} ({'OFPP_DROP' if policy == 'BLOCK' else f'{alloc_mbps:.2f} Mbps'})."
    )
    # Transmit a real binary OpenFlow 1.3 FlowMod PDU over 127.0.0.1:6653 for this device's IP
    flow_idx_map = {"f_lms": (550, 1, 1, 443), "f_video": (540, 2, 1, 3478), "f_admin": (350, 3, 2, 8443), "f_stream": (160, 4, 3, 443), "f_bulk": (150, 5, 3, 6881), "BLOCK": (600, 5, 3, 0)}
    prio, m_id, q_id, dport = flow_idx_map.get(policy, (160, 4, 3, 443))
    out_p = 0 if policy == "BLOCK" else 1
    try:
        simulator.ofp_channel.send_flow_mod(
            priority=prio,
            ip_proto=6,
            src_ip=ip,
            dst_ip=ip,
            dst_port=dport,
            meter_id=m_id,
            queue_id=q_id,
            out_port=out_p
        )
    except Exception:
        pass

    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/set_device_rate", methods=["POST"])
def set_device_rate():
    """
    Sets an explicit custom Mbps rate limit on a connected Hotspot/Wi-Fi device IP
    (or clears it back to Auto/LP when rate_mbps <= 0), persists it, and updates WinDivert.
    """
    data = request.get_json() or {}
    raw_ip = (data.get("ip") or "").strip()
    ip = simulator.live_host.validate_ipv4(raw_ip)
    if not ip:
        return jsonify({"success": False, "error": "Invalid IPv4 address."}), 400

    try:
        raw_rate = data.get("rate_mbps", 0)
        rate_mbps = float(raw_rate) if raw_rate not in (None, "") else 0.0
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid rate_mbps value."}), 400

    lp_res = simulator.last_lp_result or simulator.optimizer.solve(simulator.demands)
    alloc_map = {fl["flow_id"]: fl["allocated"] for fl in lp_res.get("flows", [])}
    cur_pol = simulator.live_host.device_policies.get(ip, "f_stream")
    fallback_rate = alloc_map.get(cur_pol, round(simulator.link_capacity * 0.2, 2))

    res_info = simulator.live_host.set_device_rate_cap(ip, rate_mbps, fallback_rate_mbps=fallback_rate)
    simulator.state_store.update(device_rate_caps=dict(simulator.live_host.device_rate_caps))
    applied_rate = res_info["custom_rate_mbps"]
    simulator.log_event(
        "info",
        "Device Rate Cap Updated",
        f"{ip} custom cap set to {applied_rate:.2f} Mbps." if applied_rate > 0 else f"{ip} custom cap cleared (Auto/LP)."
    )

    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry, {"device_rate": res_info}))


@app.route("/api/set_device_label", methods=["POST"])
def set_device_label():
    """Allows tagging a connected Wi-Fi device (especially Randomized-MAC phones) with its specific brand/name."""
    data = request.get_json() or {}
    key = (data.get("mac") or data.get("ip") or "").strip()
    label = (data.get("label") or "").strip()
    if key:
        if label:
            simulator.live_host.custom_device_labels[key] = label
        else:
            simulator.live_host.custom_device_labels.pop(key, None)
        simulator.state_store.update(custom_device_labels=dict(simulator.live_host.custom_device_labels))
        for d in simulator.live_host.lan_devices:
            if d.get("mac") == key or d.get("ip") == key:
                last_oct = d["ip"].split(".")[-1]
                d["device_name"] = f"{label} (.{last_oct})" if label else d["vendor"]
    simulator.last_host_telemetry = simulator.live_host.sample_host_telemetry(force=True)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/set_lp_policy", methods=["POST"])
def set_lp_policy():
    """Updates LP priority weights, SLA minimum guarantees (%), and contention caps (%)."""
    data = request.get_json() or {}
    updates = data.get("policy") if isinstance(data.get("policy"), dict) else data
    simulator.update_lp_policy(updates)
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/reset_lp_policy", methods=["POST"])
def reset_lp_policy():
    """Resets LP priority weights, SLA floors, and caps back to defaults."""
    simulator.reset_lp_policy()
    telemetry = simulator.recompute()
    return jsonify(_build_full_status_payload(telemetry))


@app.route("/api/fix_hotspot_dns", methods=["POST"])
def fix_hotspot_dns():
    """Restarts hung Windows ICS (SharedAccess) DNS proxy on 192.168.137.1:53 (Admin mode)."""
    res = simulator.live_host.repair_hotspot_dns()
    simulator._record_event("INFO" if res.get("success") else "WARN", "HOTSPOT_DNS", res.get("message", "Hotspot DNS check"))
    return jsonify(res)


@app.route("/api/export_telemetry", methods=["GET"])
def export_telemetry():
    """Exports the current controller snapshot (telemetry, flows, meters, devices) as JSON or CSV."""
    fmt = (request.args.get("format") or "json").lower().strip()
    payload = _build_full_status_payload()
    ts = time.strftime("%Y%m%d_%H%M%S")

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["table_id", "priority", "flow_id", "flow_name", "category", "match", "action", "rate_mbps", "packets", "bytes_mb", "meter_id"])
        for row in payload.get("flow_table", []):
            writer.writerow([
                row.get("table_id", 0),
                row.get("priority", 0),
                row.get("flow_id", ""),
                row.get("flow_name", ""),
                row.get("category", ""),
                row.get("match", ""),
                row.get("action", ""),
                row.get("rate_mbps", 0),
                row.get("packets", 0),
                row.get("bytes_mb", 0),
                row.get("meter_id", ""),
            ])
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename=sdn_flow_snapshot_{ts}.csv"}
        )

    return Response(
        json.dumps(payload, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=sdn_telemetry_snapshot_{ts}.json"}
    )


def open_browser():
    import socket
    import time
    for _ in range(50):
        time.sleep(0.15)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(('127.0.0.1', 5050)) == 0:
                break
    webbrowser.open_new("http://127.0.0.1:5050")


if __name__ == "__main__":
    print("=" * 80)
    print(" Starting OpenFlow 1.3 SDN Controller Console...")
    print(" Local URL: http://127.0.0.1:5050")
    print("=" * 80)
    Timer(1.2, open_browser).start()
    app.run(host="0.0.0.0", port=5050, debug=False, threaded=True)
