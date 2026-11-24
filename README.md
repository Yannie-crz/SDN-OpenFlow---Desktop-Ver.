# SDN-OpenFlow---Desktop-Ver.
## OpenFlow 1.3 SDN + Linear Programming QoS Network Controller & Live Traffic Orchestrator

**Lead Proponent:** Edrei Josh Cruz  
**Repository:** `https://github.com/Yannie-crz/SDN-OpenFlow---Desktop-Ver.`

---

## Overview

A real-time **OpenFlow 1.3 Software-Defined Networking (SDN) Controller & Linear Programming (HiGHS Dual-Simplex) QoS Orchestrator** built for Windows desktop, Wi-Fi LAN, and Mobile Hotspot environments.

### Core Capabilities
1. **Binary OpenFlow 1.3 (`0x04`) TCP Control Channel (`127.0.0.1:6653`)**:
   - Real TCP handshake (`OFPT_HELLO`, `OFPT_FEATURES_REQUEST`, `OFPT_FEATURES_REPLY`) and binary `OFPT_FLOW_MOD`, `OFPT_METER_MOD`, and `OFPT_STATS_REQUEST` / `REPLY` PDU exchange.
2. **Real UDP/TCP Socket Data Plane & Token-Bucket Meters (`OFPMBT_DROP`)**:
   - Stateful token-bucket policing (`OFPMF_KBPS | OFPMF_BURST`), strict priority queues (`Queue 1..3`) vs Legacy Drop-Tail FIFO bufferbloat (`4,500 KB`), and nanosecond packet timestamp queue-residence latency measurement.
3. **Live Wi-Fi & Laptop Mobile Hotspot Device Discovery (`SendARP` + OUI + WinRT)**:
   - Layer-2 Windows `iphlpapi.SendARP` sweep across local Wi-Fi and Windows Mobile Hotspot (`192.168.137.0/24`), IEEE OUI hardware brand resolution, ICMP TTL OS fingerprinting, and active `psutil` socket/process telemetry.
4. **Per-Device SDN QoS Policy, Custom Mbps Caps & WinDivert Inline Hotspot Shaper**:
   - Assign any connected Wi-Fi or Hotspot device IP directly from the **Connected Devices** table to an OpenFlow Priority Queue (`Q1`/`Q2`), a HiGHS LP-computed Meter Cap (`Meter #4`/`Meter #5`), a **custom Mbps rate cap** (`Auto Mbps` + `Set`), or `OFPP_DROP` (`Block Device`).
   - When launched as Administrator via **`run_poc_admin.bat`** with Windows Mobile Hotspot enabled (`192.168.137.0/24`), **`pydivert` (`WinDivert`)** intercepts forwarded client packets inline (`Layer.NETWORK_FORWARD`) to enforce real per-phone speed caps and blocks.
5. **Live LP Policy Tuning, Persistence, Alerts & Export**:
   - Tune HiGHS LP weights, SLA floors (%), and contention caps (%) live from the **LP Policy Tuning** tab.
   - Mode, capacity, device labels, per-device policies/caps, and LP weights persist automatically in `sdn_poc/controller_state.json`.
   - Monitor live congestion/device events in the **Events & Alerts** tab and export JSON/CSV snapshots via **Export Snapshot** (`/api/export_telemetry`).
   - Optional shared-Wi-Fi protection: set `SDN_ADMIN_PIN=<pin>` before launch to require `X-SDN-PIN` on mutating API calls.

---

## Quick Start

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. Launch the SDN Controller Console
- **Standard mode:** Double-click **`run_poc.bat`** or run `python run_poc.py`.
- **Admin / Live Hotspot Inline Shaping mode (recommended for Mobile Hotspot demos):** Double-click **`run_poc_admin.bat`** and accept the Windows Administrator UAC prompt.

The controller automatically starts the Waitress WSGI server on **`http://127.0.0.1:5050`** (and `0.0.0.0:5050` for LAN/Hotspot access) and opens your browser.

### 3. Run Automated Tests
```powershell
python -m unittest discover -s tests -v
```

---

## Architecture & Source Files

| File | Description |
| :--- | :--- |
| `run_poc.py` / `run_poc.bat` / `run_poc_admin.bat` | Application launchers (standard & auto-elevated Admin mode for WinDivert). |
| `sdn_poc/hotspot_shaper.py` | WinDivert (`pydivert`) inline `Layer.NETWORK_FORWARD` token-bucket shaper & blocker for Windows Mobile Hotspot clients (`192.168.137.0/24`). |
| `sdn_poc/state_store.py` | Thread-safe JSON persistence for mode, uplink cap, device labels, per-device policies/caps, and LP weights. |
| `sdn_poc/openflow_protocol.py` | OpenFlow 1.3 (`0x04`) binary wire protocol encoder/decoder and TCP control channel (`127.0.0.1:6653`). |
| `sdn_poc/dataplane_engine.py` | Real UDP socket forwarding engine, stateful `TokenBucketMeter` (`OFPMBT_DROP`), and priority/FIFO packet queues. |
| `sdn_poc/live_network_engine.py` | Live Windows Wi-Fi/Hotspot `SendARP` scanner, OUI/TTL device fingerprinter, per-device QoS enforcer, and 512 KB TCP payload shaper. |
| `sdn_poc/lp_optimizer.py` | SciPy `linprog(method="highs")` Linear Programming bandwidth allocation solver with live policy tuning. |
| `sdn_poc/network_simulator.py` | Thread-safe controller state coordinator bridging the data plane, LP solver, event log, and live host engine. |
| `sdn_poc/app.py` | Flask REST API backend serving telemetry, per-device OpenFlow/rate policy, LP tuning, and JSON/CSV export endpoints. |
| `sdn_poc/ryu_lp_controller.py` | Production Ryu OpenFlow 1.3 controller implementation. |
| `sdn_poc/mininet_campus_topology.py` | Cross-platform Mininet / Open vSwitch topology runner. |
| `sdn_poc/cli_poc_benchmark.py` | Command-line 50-trial empirical benchmark runner. |
| `tests/test_sdn_core.py` | Automated unit & API test suite (17 tests). |
| `CHANGELOG.md` | Full versioned log of system changes and milestones. |
| `sdn_poc/templates/index.html` | Responsive desktop & mobile SDN Controller Console UI. |
| `sdn_poc/static/css/style.css` | Clean, adaptive dashboard styling. |
| `sdn_poc/static/js/main.js` | Real-time telemetry client, topology canvas renderer, LP tuning, and per-device QoS/Mbps controls. |
