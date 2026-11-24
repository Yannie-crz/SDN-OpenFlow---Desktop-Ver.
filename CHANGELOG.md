# Changelog

All notable changes to **SDN-OpenFlow---Desktop-Ver.** are documented in this file.

---

## [2026-11-24] — Live WinDivert Hotspot Shaping, LP Policy Tuning, Persistence & Testing

### Added
- **WinDivert Inline Mobile Hotspot Packet Shaper** (`sdn_poc/hotspot_shaper.py`, `run_poc_admin.bat`):
  - Intercepts real forwarded IPv4 packets (`Layer.NETWORK_FORWARD`) for devices connected to the laptop's Windows Mobile Hotspot (`192.168.137.2`–`192.168.137.254`) without touching host-local traffic.
  - Enforces real per-device `OFPMBT_DROP` token-bucket rate policing driven by LP allocations (or custom per-device Mbps overrides) and `OFPP_DROP` packet blocking.
  - Added `run_poc_admin.bat` with automatic Windows UAC Administrator elevation and added `pydivert>=2.1.0` to `requirements.txt`.
- **Direct Per-Device Custom Mbps Rate Caps** (`/api/set_device_rate`, `sdn_poc/static/js/main.js`):
  - Added an `Auto Mbps` input + `Set` button directly in the **Connected Devices** table to set or clear explicit Mbps limits per connected Hotspot device in real time.
  - Added live measured WinDivert throughput (`• X.XM`) to each active Hotspot device's status badge.
- **Live LP Policy Tuning** (`/api/set_lp_policy`, `/api/reset_lp_policy`, **LP Policy Tuning** tab):
  - Added UI and API controls to tune HiGHS LP objective priority weights, minimum SLA floors (%), and contention caps (%) live, with instant OpenFlow meter reprogramming and persistence.
- **Events & Alerts Feed + OS Enforcement Status Badge** (**Events & Alerts** tab, header badge):
  - Added a timestamped controller event ring buffer tracking congestion transitions, newly discovered devices, forwarding mode switches, LP updates, and per-device policy/rate changes.
  - Added a live header status badge reporting `WinDivert Inline Active (X pkts | Y drop)`, `Admin (LAN Monitor)`, or `Run as Admin for Hotspot Shaping`.
- **JSON State Persistence** (`sdn_poc/state_store.py`):
  - Atomically saves and restores forwarding mode, uplink capacity, custom device labels, per-device QoS policies, custom per-device Mbps caps, and LP policy weights across restarts (`sdn_poc/controller_state.json`, git-ignored).
- **Telemetry & Flow Table Snapshot Export** (`/api/export_telemetry?format=json|csv`, **Export Snapshot** header button).
- **Optional Admin PIN Protection** (`SDN_ADMIN_PIN` environment variable requiring `X-SDN-PIN` header on mutating `POST /api/*` routes).
- **Automated Test Suite** (`tests/test_sdn_core.py`):
  - 17 `unittest` tests covering LP optimization/scaling, OpenFlow 1.3 binary wire round-trips, JSON persistence, IPv4 injection validation, WinDivert token-bucket policing, custom per-device Mbps caps, export endpoints, and optional PIN auth.

### Fixed & Hardened
- **Hotspot Device Visibility & Full Subnet Scan** (`sdn_poc/live_network_engine.py`, `sdn_poc/static/js/main.js`):
  - Pinned Windows Mobile Hotspot clients (`192.168.137.x`) to the very top of the **Connected Devices** table with a green `HOTSPOT` badge and prioritized them onto the **Network Topology** canvas.
  - Expanded Hotspot ARP discovery to the full `.2`–`.254` range and merged active client IPs directly from WinDivert.
- **IPv4 Validation, Honest OS QoS Reporting & Shutdown Cleanup** (`sdn_poc/live_network_engine.py`, `sdn_poc/app.py`):
  - Validated all IPs via `ipaddress.IPv4Address` before any PowerShell call (returning HTTP `400` on invalid input).
  - Checked Windows Admin privilege and PowerShell exit codes instead of assuming success, and added `atexit` cleanup to remove session `SDN_QOS_*` / `SDN_BLOCK_*` rules on exit.
- **Dedicated Per-Device OpenFlow Flow Table Entries** (`sdn_poc/network_simulator.py`):
  - Appended individual `ipv4_src=<ip>/32` Table 0 rules per assigned device instead of overwriting a single shared flow entry.
- **Console Branding Generalization** (`run_poc.bat`, `sdn_poc/app.py`):
  - Removed remaining legacy CHMSU console title strings.

---

## Earlier History
- `2e857db` — Generalized system title to **OpenFlow SDN Controller Console** and removed Campus/CHMSU branding.
- `210f163` — Eliminated Connected Devices horizontal scrollbar, compacted app pills/dropdowns, and fixed topology legend wrapping.
- `acef0ab` — Replaced legacy tooltip titles with live device names and active apps.
- `01d4cc4` — Added live Active Apps & Services DPI/DNS/WinNAT inspector.
- `54c8b19` — Fixed Connected Devices table layout, sticky header, single-line status badges, and raw IP/Docker hostname filtering.
- `85c8d63` — Core OpenFlow 1.3 SDN controller, HiGHS LP QoS optimizer, live Wi-Fi/Hotspot `SendARP` discovery, and per-device flow control.
