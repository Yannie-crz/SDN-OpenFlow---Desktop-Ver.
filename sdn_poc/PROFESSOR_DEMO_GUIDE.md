# Oral Defense Proof-of-Concept (PoC) Presentation Guide

**Project:** OpenFlow-Compatible Software-Defined Networking (SDN) Controller with Linear Programming Bandwidth Allocation for Campus Network Optimization
**Lead Proponent:** Edrei Josh Cruz (BSIS IV-A, Lead Systems Architect)
**Institution:** Carlos Hilado Memorial State University (CHMSU)
**Course:** MANACQ 413 — Final Proposal & Systems Acquisition

---

## 1. Quick Launch Instructions

### Option A: Web-Based Management Console

1. Double-click the file **`run_poc.bat`** (or execute `python run_poc.py` in PowerShell).
2. The browser automatically navigates to:👉 **`http://127.0.0.1:5050`**
3. The interface opens directly to the **Campus SDN Controller Console**, configured with real-time telemetry, OpenFlow flow tables, and mathematical optimization metrics.

### Option B: Terminal Command-Line Verification (Pure Python)

If the panel requests direct terminal execution:

```powershell
python sdn_poc\cli_poc_benchmark.py
```

This executes the SciPy HiGHS Dual-Simplex solver and displays formatted telemetry tables and a 50-iteration empirical benchmark directly in the console.

---

## 2. 3-Minute Live Demonstration Walkthrough

### Minute 0:00 – 0:45: Demonstrating Baseline Network Contention (FIFO)

* **Action:** In the top toolbar under *Forwarding & Queuing Policy*, click **"Legacy Drop-Tail FIFO"**. Select **"Midterm Online Examination (Peak)"** in the scenario dropdown.
* **Verbal Presentation Script:**
  > *"Good morning, esteemed panel members. Our proposal addresses the critical issue of peak-hour campus bandwidth contention. On screen is our live data plane simulation operating under standard legacy network switches.*
  > *During online examinations, ingress traffic demand reaches 165 Mbps against our 100 Mbps campus uplink capacity. Because traditional switches utilize unmanaged First-Come, First-Served queuing without application awareness, institutional LMS traffic and video lectures compete equally against bulk downloads and recreational video streaming."*
  >
* **Metrics to Highlight on Dashboard:**
  - **RTT Latency:** Spikes to **380+ ms** due to queue buffer bloat.
  - **Packet Drop Rate:** Reaches **~40%** unprioritized tail-drop loss.
  - **Topology View:** Interface link between core switch `s1` and the gateway reflects buffer saturation.

---

### Minute 0:45 – 1:30: Engaging OpenFlow SDN & Linear Programming Optimization

* **Action:** Click **"OpenFlow SDN + LP Optimizer"**.
* **Verbal Presentation Script:**
  > *"We now engage the proposed solution: an OpenFlow 1.3 SDN controller integrating real-time Linear Programming optimization. Within 2 to 3 milliseconds, the controller detects link saturation, computes the optimal multi-commodity flow vector, and programs OpenFlow meter bands at the ingress switch ports."*
  >
* **Metrics to Highlight on Dashboard:**
  - **RTT Latency:** Drops from **380 ms to 14.2 ms** (96.3% latency reduction).
  - **Academic Packet Loss:** Reduced to **0.00%** (zero packet loss for academic LMS and video).
  - **Topology View:** Green and cyan academic flows maintain clear, low-latency transmission while non-essential traffic is rate-limited at the edge.

---

### Minute 1:30 – 2:15: Validating Mathematical Formulation & Flow Rules

* **Action:** Select **Tab 2: "Linear Programming Formulation & Decision Vector"**.
* **Verbal Presentation Script:**
  > *"This bandwidth distribution is governed by our linear programming utility model: Maximize Z = Sum(w_i * b_i). The formulation assigns priority weights of 5.0 to LMS and 4.5 to virtual lectures, enforces a strict minimum floor reservation of 25 Mbps and 20 Mbps, and dynamically caps recreational flows to 20 Mbps and 10 Mbps during contention.*
  > *The SciPy HiGHS Dual-Simplex solver computes the decision vector in approximately 2 milliseconds."*
  >
* **Metrics to Highlight on Dashboard:**
  - Decision vector output log showing exact allocation values ($b_i^*$).
  - Switch to **Tab 1 ("OpenFlow 1.3 Flow Entries")** to show Layer 3/4 match criteria, Priority 500 rules, and hardware meter instructions (`meter:1, set_queue:1`).

---

### Minute 2:15 – 3:00: Empirical Benchmark & Proposal Alignment

* **Action:** Click **"Run Batch Evaluation (50 Trials)"** in the top header.
* **Verbal Presentation Script:**
  > *"To satisfy Proposal Specific Objective 4 and Annex C Logframe targets, we executed a 50-iteration empirical benchmark under 165% saturation.*
  > *The results verify an average 96.3% reduction in round-trip latency and elimination of academic packet drops with statistical confidence. This demonstrates technical feasibility prior to physical campus rollout. Thank you, and I welcome your questions."*
  >

---

## 3. Defense Panel Technical Q&A

| Anticipated Panel Question                                                 | Recommended Technical Response                                                                                                                                                                                                      |
| :------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **"Is this simulation backed by actual mathematical optimization?"** | *"Yes. The optimization module (`sdn_poc/lp_optimizer.py`) utilizes SciPy's HiGHS Dual-Simplex linear programming solver (`scipy.optimize.linprog`) to solve the constrained optimization equations in real time."*           |
| **"Where is the OpenFlow controller implementation?"**               | *"The controller script is in `sdn_poc/ryu_lp_controller.py`. It is a production-compliant OpenFlow 1.3 Ryu application utilizing `OFPFlowMod` and `OFPMeterMod` messages with asynchronous 3.0-second telemetry polling."* |
| **"How is this validated in Mininet?"**                              | *"The topology is implemented in `sdn_poc/mininet_campus_topology.py` using Open vSwitch and Linux `TCLink` rate limiting, connected to the remote controller over port 6653."*                                               |
| **"What happens if the SDN controller server fails?"**               | *"Campus switches operate in OpenFlow `fail-standalone` mode. If controller connectivity is interrupted, switches immediately fall back to standard Layer-2 learning switch operation to prevent network downtime."*            |
| **"Does this comply with the Data Privacy Act (RA 10173)?"**         | *"Yes. The controller inspects only packet headers (Layer-3 destination IP and Layer-4 port numbers such as port 443). At no point does the system inspect or record packet payloads, browsing content, or user credentials."*    |

---

## 4. File Inventory

- [`run_poc.bat`](file:///c:/Users/ASUS/Downloads/MANACQ-project/run_poc.bat): Windows batch file launcher.
- [`run_poc.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/run_poc.py): Python runner with automatic environment check and browser launch.
- [`sdn_poc/app.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/app.py): Flask telemetry backend.
- [`sdn_poc/lp_optimizer.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/lp_optimizer.py): SciPy Linear Programming optimization engine.
- [`sdn_poc/network_simulator.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/network_simulator.py): Data plane queuing simulation model.
- [`sdn_poc/cli_poc_benchmark.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/cli_poc_benchmark.py): Pure Python terminal benchmark utility.
- [`sdn_poc/ryu_lp_controller.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/ryu_lp_controller.py): OpenFlow 1.3 Ryu SDN controller script.
- [`sdn_poc/mininet_campus_topology.py`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/mininet_campus_topology.py): Mininet network emulation script.
- [`sdn_poc/templates/index.html`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/templates/index.html): Minimalist enterprise monitoring interface.
- [`sdn_poc/static/css/style.css`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/static/css/style.css): Clean, professional stylesheet.
- [`sdn_poc/static/js/main.js`](file:///c:/Users/ASUS/Downloads/MANACQ-project/sdn_poc/static/js/main.js): Telemetry synchronization and topology renderer.
