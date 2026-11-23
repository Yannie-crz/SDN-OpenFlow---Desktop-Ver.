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
4. **Per-Device SDN QoS Policy & Live 512 KB TCP Payload Shaper**:
   - Assign any connected Wi-Fi or Hotspot device IP directly from the **Connected Devices** table to an OpenFlow Priority Queue (`Q1`/`Q2`), a HiGHS LP-computed Meter Cap (`Meter #4`/`Meter #5`), or `OFPP_DROP` (`Block Device`), with Windows Kernel `NetQosPolicy` (`pacer.sys`) / Firewall integration and live 512 KB TCP socket throughput verification.

---

## Quick Start

### 1. Install Dependencies
```powershell
pip install -r requirements.txt
```

### 2. Launch the SDN Controller Console
Double-click **`run_poc.bat`** or run:
```powershell
python run_poc.py
```
The controller automatically starts the Waitress WSGI server on **`http://127.0.0.1:5050`** (and `0.0.0.0:5050` for LAN/Hotspot access) and opens your browser.

---

## Architecture & Source Files

| File | Description |
| :--- | :--- |
| `run_poc.py` / `run_poc.bat` | Application launcher with stale-port cleanup and dependency checks. |
| `sdn_poc/openflow_protocol.py` | OpenFlow 1.3 (`0x04`) binary wire protocol encoder/decoder and TCP control channel (`127.0.0.1:6653`). |
| `sdn_poc/dataplane_engine.py` | Real UDP socket forwarding engine, stateful `TokenBucketMeter` (`OFPMBT_DROP`), and priority/FIFO packet queues. |
| `sdn_poc/live_network_engine.py` | Live Windows Wi-Fi/Hotspot `SendARP` scanner, OUI/TTL device fingerprinter, per-device QoS enforcer, and 512 KB TCP payload shaper. |
| `sdn_poc/lp_optimizer.py` | SciPy `linprog(method="highs")` Linear Programming bandwidth allocation solver. |
| `sdn_poc/network_simulator.py` | Thread-safe controller state coordinator bridging the data plane, LP solver, and live host engine. |
| `sdn_poc/app.py` | Flask REST API backend serving real-time telemetry and per-device OpenFlow policy endpoints. |
| `sdn_poc/ryu_lp_controller.py` | Production Ryu OpenFlow 1.3 controller implementation. |
| `sdn_poc/mininet_campus_topology.py` | Cross-platform Mininet / Open vSwitch topology runner. |
| `sdn_poc/cli_poc_benchmark.py` | Command-line 50-trial empirical benchmark runner. |
| `sdn_poc/templates/index.html` | Responsive desktop & mobile SDN Controller Console UI. |
| `sdn_poc/static/css/style.css` | Clean, adaptive dashboard styling. |
| `sdn_poc/static/js/main.js` | Real-time telemetry client, topology canvas renderer, and per-device QoS controls. |
