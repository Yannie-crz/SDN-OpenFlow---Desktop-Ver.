# OpenFlow SDN + Linear Programming Campus Network Orchestrator
## Capstone Research Proposal Proof-of-Concept (PoC)

**Lead Proponent:** Edrei Josh Cruz (BSIS IV-A, Lead Systems Architect)  
**Institution:** Carlos Hilado Memorial State University (CHMSU)  
**Course:** MANACQ 413 — Information Systems Acquisition & Capstone Defense  
**Baseline Reference:** Universidad de Costa Rica (UCR) 2017 Priority Routing Study  

---

## Quick Start

### Web Management Console
Double-click:
```cmd
run_poc.bat
```
*(Or execute `python run_poc.py` in PowerShell / Command Prompt)*

Access the local controller interface at:  
👉 **`http://127.0.0.1:5050`**

- **Policy Selector:** Toggle between **"Legacy Drop-Tail FIFO"** (demonstrates unmanaged buffer bloat, ~380ms latency, and ~40% tail drop) and **"OpenFlow SDN + LP Optimizer"** (demonstrates 14.2ms latency, 0.00% packet loss, and guaranteed SLA floor).
- **Traffic Scenario Dropdown:** Switch between *Midterm Online Examination (Peak)*, *High Congestion*, *Standard Academic Hours*, and *Off-Peak*.
- **Live OpenFlow 1.3 Flow Entries:** Inspect active Layer 3/4 flow matching rules, meter bands, priority levels, and packet counters.
- **Batch Evaluation:** Run the 50-trial empirical benchmark comparing baseline FIFO vs SDN-LP.

---

### Command-Line Execution (Terminal Only)
For a terminal demonstration without a web browser:
```powershell
python sdn_poc\cli_poc_benchmark.py
```
This runs the SciPy HiGHS Dual-Simplex solver and displays ASCII performance comparison tables and 50-trial statistics directly in the terminal.

---

## Project Structure & Architecture

| File | Description |
| :--- | :--- |
| **[`run_poc.bat`](file:///c:/Users/ASUS/Downloads/MANACQ-project/run_poc.bat)** | Windows batch launcher. |
| **[`run_poc.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/run_poc.py)** | Python starter script with environment validation and browser launch. |
| **[`sdn_poc/PROFESSOR_DEMO_GUIDE.md`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/PROFESSOR_DEMO_GUIDE.md)** | 3-minute oral defense presentation script and technical Q&A reference. |
| **[`sdn_poc/lp_optimizer.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/lp_optimizer.py)** | Linear Programming engine using SciPy (`scipy.optimize.linprog`). |
| **[`sdn_poc/network_simulator.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/network_simulator.py)** | Data plane queuing simulator (FIFO drop-tail vs OpenFlow meter bands). |
| **[`sdn_poc/cli_poc_benchmark.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/cli_poc_benchmark.py)** | Terminal CLI evaluation script. |
| **[`sdn_poc/ryu_lp_controller.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/ryu_lp_controller.py)** | Production Ryu OpenFlow 1.3 controller application (`OFPFlowMod`, `OFPMeterMod`). |
| **[`sdn_poc/mininet_campus_topology.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/mininet_campus_topology.py)** | Mininet 2.3.0 campus network topology script. |
| **[`sdn_poc/app.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/app.py)** | Flask Web backend providing REST telemetry endpoints. |
| **[`sdn_poc/templates/index.html`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/templates/index.html)** | Minimalist enterprise monitoring interface. |
| **[`sdn_poc/static/css/style.css`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/static/css/style.css)** | Professional stylesheet with understated palette and clean typography. |
| **[`sdn_poc/static/js/main.js`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/static/js/main.js)** | Telemetry synchronization and vector topology renderer. |
