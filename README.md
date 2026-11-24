# SDN-OpenFlow---Desktop-Ver.

OpenFlow 1.3 SDN Controller and Linear Programming QoS Traffic Manager for Windows desktop, Wi-Fi LAN, and Mobile Hotspot testing.

## Project Identification
- **Proponent:** Edrei Josh Cruz
- **Course & Section:** BSIS IV-A
- **Subject:** MANACQ 413
- **Instructor:** Jose Leo G. Redoblo
- **Repository:** `https://github.com/Yannie-crz/SDN-OpenFlow---Desktop-Ver.`

---

## Project Overview

This project implements a desktop Proof-of-Concept (PoC) Software-Defined Networking (SDN) controller that combines OpenFlow 1.3 flow/meter control with a Linear Programming (SciPy HiGHS) bandwidth allocator. It lets you compare unmanaged Drop-Tail FIFO queuing against prioritized OpenFlow QoS scheduling using both simulated contention scenarios and live traffic from the host PC and devices connected to the laptop's Windows Mobile Hotspot.

### Main Modules
- **OpenFlow 1.3 Control Channel (`sdn_poc/openflow_protocol.py`):** Handles binary OpenFlow 1.3 (`0x04`) message encoding/decoding (`OFPT_HELLO`, `OFPT_FEATURES_REQUEST/REPLY`, `OFPT_FLOW_MOD`, `OFPT_METER_MOD`, `OFPT_MULTIPART_REQUEST/REPLY`) over a local TCP socket (`127.0.0.1:6653`).
- **Linear Programming QoS Optimizer (`sdn_poc/lp_optimizer.py`):** Uses `scipy.optimize.linprog` (`highs-ds`) to allocate bandwidth across five traffic classes under uplink capacity limits, priority SLA floors, and casual traffic caps. Weights and limits can be adjusted live in the web console.
- **Data Plane & Token-Bucket Meters (`sdn_poc/dataplane_engine.py`):** Runs a local UDP packet-switching loop with stateful `OFPMBT_DROP` token-bucket meters and 3 priority queues vs. a shared Drop-Tail FIFO buffer.
- **Live Wi-Fi & Hotspot Discovery (`sdn_poc/live_network_engine.py`):** Reads host adapter throughput and active sockets via `psutil`, scans local Wi-Fi and Mobile Hotspot (`192.168.137.0/24`) devices via Windows `SendARP` and WinRT, and runs a 512 KB TCP payload shaper test.
- **Inline Hotspot Packet Shaper (`sdn_poc/hotspot_shaper.py`):** Uses `pydivert` (`WinDivert`, `Layer.NETWORK_FORWARD`) when launched as Administrator to apply real per-device Mbps caps and `OFPP_DROP` blocks on forwarded Mobile Hotspot traffic.
- **State Persistence & Event Logging (`sdn_poc/state_store.py`, `sdn_poc/network_simulator.py`):** Saves mode, link capacity, custom device labels, per-device policies/rate caps, and LP weights to `sdn_poc/controller_state.json`, and records congestion and policy events.
- **Web Console & REST API (`sdn_poc/app.py`, `sdn_poc/templates/index.html`, `sdn_poc/static/`):** Flask + Waitress dashboard with live topology view, per-device QoS/Mbps controls, 50-trial benchmark runner, and JSON/CSV snapshot export.
- **Linux/Mininet & CLI Benchmark Scripts (`sdn_poc/ryu_lp_controller.py`, `sdn_poc/mininet_campus_topology.py`, `sdn_poc/cli_poc_benchmark.py`):** Ryu controller app, Mininet/OVS topology script, and command-line 50-trial benchmark.

---

## Setup and Usage

### 1. Install Python Packages
```powershell
pip install -r requirements.txt
```

### 2. Run the Controller
- **Standard launch:** Double-click `run_poc.bat` or run:
  ```powershell
  python run_poc.py
  ```
- **Admin launch (for live Windows Mobile Hotspot shaping with WinDivert):** Double-click `run_poc_admin.bat` and accept the Administrator prompt.

The web dashboard starts on `http://127.0.0.1:5050` and opens automatically in the browser.

### 3. Run Unit Tests
```powershell
python -m unittest discover -s tests -v
```

### 4. Optional Access PIN
To restrict write endpoints when running on a shared network, set `SDN_ADMIN_PIN` before starting the server (mutating `POST /api/*` requests will then require the `X-SDN-PIN` header).

---

## Repository Structure

- `run_poc.py` / `run_poc.bat` / `run_poc_admin.bat` - Startup scripts (standard and Administrator mode)
- `requirements.txt` - Python dependencies (`flask`, `waitress`, `scipy`, `numpy`, `psutil`, `pydivert`)
- `sdn_poc/` - Controller backend, LP optimizer, OpenFlow protocol, data plane, WinDivert shaper, and web UI
- `tests/test_sdn_core.py` - Unit and API tests
- `CHANGELOG.md` - Development history and change log
