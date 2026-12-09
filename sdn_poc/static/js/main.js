/**
 * Campus SDN Controller Console
 * Data Plane Telemetry & OpenFlow Flow Orchestrator
 * JavaScript Engine: main.js
 */

let currentMode = "SDN_LP";
let currentTrafficSource = "LIVE_HOST";
let currentLinkCapacity = 10.0;
let stateVersion = 0;
let latestLiveHost = null;
let telemetryData = null;
let currentDemands = {
    f_lms: 0.0,
    f_video: 0.0,
    f_admin: 0.0,
    f_stream: 0.0,
    f_bulk: 0.0
};
let sliderDebounceTimer = null;
let pollTimer = null;

// Canvas Topology Setup
const canvas = document.getElementById("topologyCanvas");
const ctx = canvas.getContext("2d");

// Precise layout coordinates (760 x 380 canvas)
const nodes = {
    gw: { id: "gw", name: "Gateway", sub: "10.0.0.1", type: "gateway", x: 60, y: 190, color: "#64748b" },
    s1_core: { id: "s1_core", name: "Host SDN Core", sub: "DPID 0x01", type: "switch", x: 205, y: 190, color: "#2563eb" },
    s2_acad: { id: "s2_acad", name: "Priority Tier", sub: "Queue 1 · SLA", type: "switch", x: 380, y: 95, color: "#059669" },
    s3_admn: { id: "s3_admn", name: "Services Tier", sub: "Queue 2 · MIS", type: "switch", x: 380, y: 190, color: "#2563eb" },
    s4_dorm: { id: "s4_dorm", name: "Clients Tier", sub: "Meter · Cap", type: "switch", x: 380, y: 285, color: "#d97706" },
    h_lms: { id: "h_lms", name: "Web & Cloud", sub: "10.0.1.15", type: "host", x: 565, y: 70, color: "#059669", fid: "f_lms" },
    h_video: { id: "h_video", name: "Video/VoIP", sub: "10.0.1.25", type: "host", x: 565, y: 130, color: "#0284c7", fid: "f_video" },
    h_admin: { id: "h_admin", name: "Workstation", sub: "10.0.2.10", type: "host", x: 565, y: 190, color: "#2563eb", fid: "f_admin" },
    h_stream: { id: "h_stream", name: "HD Stream", sub: "10.0.3.50", type: "host", x: 565, y: 250, color: "#d97706", fid: "f_stream" },
    h_bulk: { id: "h_bulk", name: "Bulk Sync", sub: "10.0.3.80", type: "host", x: 565, y: 310, color: "#dc2626", fid: "f_bulk" }
};

const links = [
    { from: "s1_core", to: "gw", label: "eth0 (100M Bottleneck)", isUplink: true },
    { from: "s2_acad", to: "s1_core", label: "p1" },
    { from: "s3_admn", to: "s1_core", label: "p2" },
    { from: "s4_dorm", to: "s1_core", label: "p3" },
    { from: "h_lms", to: "s2_acad", label: "eth1" },
    { from: "h_video", to: "s2_acad", label: "eth2" },
    { from: "h_admin", to: "s3_admn", label: "eth1" },
    { from: "h_stream", to: "s4_dorm", label: "eth1" },
    { from: "h_bulk", to: "s4_dorm", label: "eth2" }
];

// Rich Architectural & Telemetry Metadata for Hover Explanations
const nodeMeta = {
    gw: {
        title: "WAN Gateway Router",
        badge: "WAN Egress Trunk",
        badgeClass: "badge-blue",
        role: "Default gateway router connecting the local Wi-Fi / LAN network to the upstream ISP.",
        specs: [
            { label: "IP Address", val: "Auto-Detected" },
            { label: "Interface", val: "eth0 (Core Uplink)" },
            { label: "Bandwidth Cap", val: "Dynamic Egress Trunk" }
        ],
        note: "Physical link bottleneck of the network. Under FIFO during peak hours, unmanaged queues overflow here, causing packet drops and bufferbloat."
    },
    s1_core: {
        title: "Host SDN Core (Laptop Datapath)",
        badge: "DPID: 0000000000000001",
        badgeClass: "badge-blue",
        role: "Software OpenFlow 1.3 datapath and WinDivert shaper running on this host laptop.",
        specs: [
            { label: "OpenFlow Spec", val: "v1.3 (0x04 Wire Protocol)" },
            { label: "QoS Tiers", val: "p1 (Priority), p2 (Services), p3 (Clients)" },
            { label: "Egress Uplink", val: "eth0 -> WAN Gateway" }
        ],
        note: "Orchestrates traffic prioritization on this laptop. Under SDN-LP, dynamically enforces meter rate-limiting bands (OFPMeterMod) and priority queue steering calculated by the SciPy HiGHS LP optimizer."
    },
    s2_acad: {
        title: "Priority QoS Tier (Queue 1)",
        badge: "Queue 1 · Fast-Lane",
        badgeClass: "badge-green",
        role: "High-priority queue tier for Web/LMS apps and real-time Video/VoIP flows.",
        specs: [
            { label: "Core Link", val: "p1 -> Host SDN Core" },
            { label: "Logical Flows", val: "eth1 (Web/LMS), eth2 (Video/VoIP)" }
        ],
        note: "Classified under highest SLA priority (Weight 5.0 & 4.5). Forwarded via dedicated Priority Queue 1 with guaranteed bandwidth reservation and zero congestion packet loss."
    },
    s3_admn: {
        title: "Services QoS Tier (Queue 2)",
        badge: "Queue 2 · Assured SLA",
        badgeClass: "badge-blue",
        role: "Assured queue tier for workstation, MIS portal, and system service flows.",
        specs: [
            { label: "Core Link", val: "p2 -> Host SDN Core" },
            { label: "Logical Flows", val: "eth1 (System & MIS Services)" }
        ],
        note: "Handles essential workstation and server transactions (Weight 3.0). Guaranteed a minimum reserved bandwidth floor in Queue 2."
    },
    s4_dorm: {
        title: "Clients QoS Tier (Meter-Policed)",
        badge: "Queue 3 · Meter-Policed",
        badgeClass: "badge-amber",
        role: "Best-effort tier for media streaming and bulk background downloads.",
        specs: [
            { label: "Core Link", val: "p3 -> Host SDN Core" },
            { label: "Logical Flows", val: "eth1 (Media Stream), eth2 (Bulk Sync)" }
        ],
        note: "Elastic best-effort traffic. During congestion, the SDN LP optimizer dynamically programs OFPMBT_DROP meters (#4 and #5) here to throttle bulk usage and protect priority traffic."
    },
    h_lms: {
        title: "Web & Cloud Apps Host",
        badge: "Queue 1 · Weight 5.0",
        badgeClass: "badge-green",
        role: "Interactive HTTPS web applications, cloud portals, and low-latency sessions.",
        specs: [
            { label: "Transport Port", val: "TCP 443 (HTTPS)" },
            { label: "SLA Guarantee", val: "Loss: 0.0%, Low RTT" }
        ],
        note: "Highest priority flow class (W: 5.0). Protected with a hard constraint bandwidth floor (B_i >= F_i) in Queue 1."
    },
    h_video: {
        title: "Video & VoIP Calls Host",
        badge: "Queue 1 · Weight 4.5",
        badgeClass: "badge-cyan",
        role: "Real-time video conferencing, WebRTC media, and VoIP audio/video streams.",
        specs: [
            { label: "Transport Port", val: "UDP/TCP 3478 (WebRTC)" },
            { label: "SLA Guarantee", val: "Jitter < 10ms, Loss < 0.5%" }
        ],
        note: "Interactive real-time media requires bounded latency and minimal jitter. Scheduled in Priority Queue 1 ahead of bulk traffic."
    },
    h_admin: {
        title: "System & Dev Services Host",
        badge: "Queue 2 · Weight 3.0",
        badgeClass: "badge-blue",
        role: "Workstation services, databases, SSH/Git, and control-plane APIs.",
        specs: [
            { label: "Transport Port", val: "TCP 8443 / 22 / 3306" },
            { label: "SLA Guarantee", val: "Guaranteed Floor (Queue 2)" }
        ],
        note: "Transactional service workload (W: 3.0). Assured forwarding in Queue 2 prevents connection timeouts under load."
    },
    h_stream: {
        title: "Media Streaming Host",
        badge: "Meter #4 · Weight 1.0",
        badgeClass: "badge-amber",
        role: "High-bandwidth video playback (YouTube, TikTok, Netflix) and media feeds.",
        specs: [
            { label: "Transport Port", val: "TCP/UDP 443 (QUIC)" },
            { label: "Service Class", val: "Elastic / Meter-Capped" }
        ],
        note: "Adaptive streaming tolerates rate shaping. Policed by OpenFlow Meter #4 during congestion so Queue 1/2 traffic maintains full SLA."
    },
    h_bulk: {
        title: "Bulk & File Sync Host",
        badge: "Meter #5 · Weight 0.5",
        badgeClass: "badge-red",
        role: "Large file downloads, cloud background sync, OS updates, and P2P transfers.",
        specs: [
            { label: "Transport Port", val: "TCP/UDP 6881 / Dynamic" },
            { label: "Service Class", val: "Scavenger / Meter-Capped" }
        ],
        note: "Lowest priority traffic (W: 0.5). First to be rate-limited by OpenFlow Meter #5 (OFPMBT_DROP) when total demand exceeds link capacity."
    }
};

const linkMeta = {
    "s1_core-gw": {
        title: "Core WAN Uplink (Bottleneck)",
        badge: "Egress Trunk",
        badgeClass: "badge-red",
        specs: [
            { label: "Switch Port", val: "Host SDN Core eth0 -> Gateway" },
            { label: "Contention Point", val: "Core Aggregation Egress" }
        ],
        note: "The primary optimization target. Under SDN-LP, the SciPy HiGHS solver dynamically allocates egress capacity according to flow priority weights."
    },
    "s2_acad-s1_core": {
        title: "Priority Distribution Trunk",
        badge: "Port p1 · Queue 1",
        badgeClass: "badge-green",
        specs: [
            { label: "Source Switch", val: "Priority Tier (Priority)" },
            { label: "Ingress Port", val: "Host SDN Core Port p1" }
        ],
        note: "Protected trunk line carrying Web & Cloud and Video/VoIP traffic with strict scheduling priority."
    },
    "s3_admn-s1_core": {
        title: "Services Distribution Trunk",
        badge: "Port p2 · Queue 2",
        badgeClass: "badge-blue",
        specs: [
            { label: "Source Switch", val: "Services Tier (Services)" },
            { label: "Ingress Port", val: "Host SDN Core Port p2" }
        ],
        note: "Carries workstation and system service flows with reserved SLA bandwidth allocation."
    },
    "s4_dorm-s1_core": {
        title: "Client & Media Trunk",
        badge: "Port p3 · Meter-Policed",
        badgeClass: "badge-amber",
        specs: [
            { label: "Source Switch", val: "Clients Tier (Clients)" },
            { label: "Ingress Port", val: "Host SDN Core Port p3" }
        ],
        note: "Subject to dynamic OpenFlow meter band throttling whenever total ingress demand exceeds link capacity."
    },
    "h_lms-s2_acad": {
        title: "Priority Host Access Link (eth1)",
        badge: "Priority Tier · eth1",
        badgeClass: "badge-green",
        specs: [
            { label: "Interface", val: "Priority Tier eth1" },
            { label: "Flow Class", val: "f_lms (Queue 1 • W: 5.0)" }
        ],
        note: "High-priority access link mapped to OpenFlow Queue 1 and Meter #1."
    },
    "h_video-s2_acad": {
        title: "Video/VoIP Access Link (eth2)",
        badge: "Priority Tier · eth2",
        badgeClass: "badge-cyan",
        specs: [
            { label: "Interface", val: "Priority Tier eth2" },
            { label: "Flow Class", val: "f_video (Queue 1 • W: 4.5)" }
        ],
        note: "Low-jitter real-time media access link mapped to OpenFlow Queue 1 and Meter #2."
    },
    "h_admin-s3_admn": {
        title: "Services Access Link (eth1)",
        badge: "Services Tier · eth1",
        badgeClass: "badge-blue",
        specs: [
            { label: "Interface", val: "Services Tier eth1" },
            { label: "Flow Class", val: "f_admin (Queue 2 • W: 3.0)" }
        ],
        note: "Assured service access link mapped to OpenFlow Queue 2 and Meter #3."
    },
    "h_stream-s4_dorm": {
        title: "Media Stream Access Link (eth1)",
        badge: "Clients Tier · eth1",
        badgeClass: "badge-amber",
        specs: [
            { label: "Interface", val: "Clients Tier eth1" },
            { label: "Flow Class", val: "f_stream (Meter #4 • W: 1.0)" }
        ],
        note: "Best-effort media streaming link policed by OpenFlow Meter #4."
    },
    "h_bulk-s4_dorm": {
        title: "Bulk Transfer Access Link (eth2)",
        badge: "Clients Tier · eth2",
        badgeClass: "badge-red",
        specs: [
            { label: "Interface", val: "Clients Tier eth2" },
            { label: "Flow Class", val: "f_bulk (Meter #5 • W: 0.5)" }
        ],
        note: "Scavenger bulk traffic link policed by OpenFlow Meter #5."
    }
};

// Tooltip State & Helpers
let hoveredEntity = null;

function distToSegment(px, py, x1, y1, x2, y2) {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const lenSq = dx * dx + dy * dy;
    if (lenSq === 0) return Math.hypot(px - x1, py - y1);
    let t = ((px - x1) * dx + (py - y1) * dy) / lenSq;
    t = Math.max(0, Math.min(1, t));
    const projX = x1 + t * dx;
    const projY = y1 + t * dy;
    return Math.hypot(px - projX, py - projY);
}

function getCanvasCoords(e) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    return {
        x: (e.clientX - rect.left) * scaleX,
        y: (e.clientY - rect.top) * scaleY
    };
}

function findHitNode(cx, cy) {
    for (const [id, n] of Object.entries(nodes)) {
        if (n.type === "switch" || n.type === "gateway") {
            const w = 78;
            const h = 42;
            if (Math.abs(cx - n.x) <= w / 2 + 3 && Math.abs(cy - n.y) <= h / 2 + 3) {
                return { type: "node", id: id, node: n };
            }
        } else {
            // Host: circle (r=8) + text label extending to x+180
            if (cx >= n.x - 14 && cx <= n.x + 185 && Math.abs(cy - n.y) <= 16) {
                return { type: "node", id: id, node: n };
            }
        }
    }
    return null;
}

function findHitLink(cx, cy) {
    for (const l of links) {
        const n1 = nodes[l.from];
        const n2 = nodes[l.to];
        if (!n1 || !n2) continue;
        const d = distToSegment(cx, cy, n1.x, n1.y, n2.x, n2.y);
        if (d <= 7) {
            return { type: "link", link: l };
        }
    }
    return null;
}

function positionTooltip(e) {
    const tooltipEl = document.getElementById("topologyTooltip");
    const section = document.querySelector(".topology-section");
    if (!tooltipEl || !section) return;

    const sRect = section.getBoundingClientRect();
    let left = e.clientX - sRect.left + 16;
    let top = e.clientY - sRect.top + 16;

    const ttWidth = 295;
    const ttHeight = 180;

    if (left + ttWidth > sRect.width - 12) {
        left = e.clientX - sRect.left - ttWidth - 14;
    }
    if (top + ttHeight > sRect.height - 10) {
        top = Math.max(10, e.clientY - sRect.top - ttHeight - 10);
    }

    tooltipEl.style.left = `${Math.max(10, left)}px`;
    tooltipEl.style.top = `${Math.max(10, top)}px`;
}

function showTooltip(e, html) {
    const tooltipEl = document.getElementById("topologyTooltip");
    if (!tooltipEl) return;
    tooltipEl.innerHTML = html;
    tooltipEl.classList.add("visible");
    positionTooltip(e);
}

function hideTooltip() {
    const tooltipEl = document.getElementById("topologyTooltip");
    if (!tooltipEl) return;
    tooltipEl.classList.remove("visible");
}

function generateTooltipHtml(hit) {
    if (!hit) return "";

    if (hit.type === "node") {
        const n = hit.node;
        const meta = nodeMeta[hit.id] || {
            title: n.name,
            badge: n.sub,
            badgeClass: "badge-blue",
            specs: [],
            note: "Active OpenFlow network element."
        };

        let ttTitle = meta.title;
        let ttBadge = meta.badge;
        let ttNote = meta.note;
        let rowsHtml = "";
        if (n.liveDevice && currentTrafficSource === "LIVE_HOST") {
            const d = n.liveDevice;
            ttTitle = d.device_name || d.vendor;
            ttBadge = d.qos_slice || meta.badge;
            const appsStr = Array.isArray(d.active_apps) && d.active_apps.length ? d.active_apps.join(", ") : "HTTPS / QUIC";
            ttNote = `Live connected device on ${d.ssid || 'Wi-Fi'} mapped to OpenFlow port ${d.switch_port || 's1'}.`;
            rowsHtml += `<div class="tt-row"><span>Active Apps:</span><strong>${appsStr}</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>IPv4 Address:</span><strong>${d.ip}</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>MAC Address:</span><strong>${d.mac}</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Status &amp; Ping:</span><strong style="color:${d.status === 'BLOCKED' ? '#dc2626' : '#059669'};">${d.status || 'ONLINE'} • ${d.rtt_ms} ms</strong></div>`;
        } else if (n.id === "gw" && currentTrafficSource === "LIVE_HOST" && latestLiveHost) {
            const wlan = latestLiveHost.wlan_info || {};
            ttTitle = `WAN Gateway (${wlan.ssid || 'Router'})`;
            ttBadge = `${currentLinkCapacity.toFixed(1)} Mbps Cap`;
            rowsHtml += `<div class="tt-row"><span>Gateway IP:</span><strong>${latestLiveHost.gateway_ip || 'Auto-Detected'}</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Wi-Fi SSID:</span><strong>${wlan.ssid || 'Local Wi-Fi'} (${wlan.radio_type || '802.11ax'})</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Bandwidth Cap:</span><strong>${currentLinkCapacity.toFixed(1)} Mbps Full Duplex</strong></div>`;
        } else {
            meta.specs.forEach(s => {
                rowsHtml += `<div class="tt-row"><span>${s.label}:</span><strong>${s.val}</strong></div>`;
            });
        }

        if (n.fid && currentDemands[n.fid] !== undefined) {
            const dem = currentDemands[n.fid];
            const fMetric = telemetryData && telemetryData.flow_metrics && telemetryData.flow_metrics[n.fid];
            const alloc = fMetric ? fMetric.throughput : dem;
            const loss = fMetric ? fMetric.loss_pct : 0.0;
            const isFifo = currentMode === "TRADITIONAL_FIFO";

            rowsHtml += `<div class="tt-row"><span>Live Ingress Demand:</span><strong>${dem.toFixed(2)} Mbps</strong></div>`;
            if (isFifo) {
                rowsHtml += `<div class="tt-row"><span>Delivered Rate:</span><strong style="color:${loss > 0 ? '#dc2626' : '#2563eb'}">${alloc.toFixed(2)} Mbps (${loss.toFixed(1)}% drop)</strong></div>`;
            } else {
                rowsHtml += `<div class="tt-row"><span>Delivered Rate:</span><strong style="color:#059669">${alloc.toFixed(2)} Mbps (100% SLA)</strong></div>`;
            }
        } else if (n.id === "gw" && telemetryData) {
            rowsHtml += `<div class="tt-row"><span>Total Ingress Demand:</span><strong>${telemetryData.total_demand_mbps.toFixed(2)} Mbps</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Egress Throughput:</span><strong>${telemetryData.total_throughput_mbps.toFixed(2)} / ${currentLinkCapacity.toFixed(1)} Mbps</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Link Utilization:</span><strong>${telemetryData.link_utilization_pct.toFixed(1)}%</strong></div>`;
        } else if (n.id === "s1_core") {
            const isFifo = currentMode === "TRADITIONAL_FIFO";
            rowsHtml += `<div class="tt-row"><span>Active Orchestration:</span><strong>${isFifo ? 'Traditional Drop-Tail FIFO' : 'OpenFlow 1.3 + HiGHS LP'}</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Bottleneck State:</span><strong style="color:${telemetryData && telemetryData.is_congested ? (isFifo ? '#dc2626' : '#2563eb') : '#059669'}">${telemetryData && telemetryData.is_congested ? (isFifo ? 'Tail Drop Discarding' : 'Linear Programming Active') : 'Normal Load (Conforming)'}</strong></div>`;
        }

        return `
            <div class="tt-header">
                <span class="tt-title">${ttTitle}</span>
                <span class="tt-badge ${meta.badgeClass}">${ttBadge}</span>
            </div>
            ${rowsHtml}
            <div class="tt-desc">${ttNote}</div>
        `;
    }

    if (hit.type === "link") {
        const l = hit.link;
        const key1 = `${l.from}-${l.to}`;
        const key2 = `${l.to}-${l.from}`;
        const meta = linkMeta[key1] || linkMeta[key2] || {
            title: `Link: ${l.from} -> ${l.to}`,
            badge: l.label || "Internal Link",
            badgeClass: "badge-blue",
            specs: [
                { label: "Endpoints", val: `${l.from} <-> ${l.to}` }
            ],
            note: "Campus internal datapath link."
        };

        let rowsHtml = "";
        meta.specs.forEach(s => {
            rowsHtml += `<div class="tt-row"><span>${s.label}:</span><strong>${s.val}</strong></div>`;
        });

        if (l.isUplink && telemetryData) {
            rowsHtml += `<div class="tt-row"><span>Current Throughput:</span><strong>${telemetryData.total_throughput_mbps.toFixed(1)} / 100.0 Mbps</strong></div>`;
            rowsHtml += `<div class="tt-row"><span>Congestion State:</span><strong style="color:${telemetryData.is_congested ? (currentMode === 'SDN_LP' ? '#2563eb' : '#dc2626') : '#059669'}">${telemetryData.is_congested ? (currentMode === 'SDN_LP' ? 'Prioritized LP Sharing' : 'Contention Drop-Tail') : 'Within Capacity'}</strong></div>`;
        }

        return `
            <div class="tt-header">
                <span class="tt-title">${meta.title}</span>
                <span class="tt-badge ${meta.badgeClass}">${meta.badge}</span>
            </div>
            ${rowsHtml}
            <div class="tt-desc">${meta.note}</div>
        `;
    }

    return "";
}

function onCanvasMouseMove(e) {
    const coords = getCanvasCoords(e);
    const hitNode = findHitNode(coords.x, coords.y);
    const hitLink = hitNode ? null : findHitLink(coords.x, coords.y);
    const hit = hitNode || hitLink;

    if (hit) {
        hoveredEntity = hit;
        canvas.style.cursor = "pointer";
        const html = generateTooltipHtml(hit);
        showTooltip(e, html);
    } else {
        if (hoveredEntity) {
            hoveredEntity = null;
            canvas.style.cursor = "default";
            hideTooltip();
        }
    }
}

function onCanvasMouseLeave() {
    hoveredEntity = null;
    canvas.style.cursor = "default";
    hideTooltip();
}

let particles = [];
const NUM_PARTICLES = 40;

function createParticle(flowId, color, pathNodes) {
    return {
        flowId: flowId,
        color: color,
        path: pathNodes,
        pathIndex: 0,
        progress: 0,
        speed: 0.012 + Math.random() * 0.006,
        dropped: false,
        dropAlpha: 1.0
    };
}

function initParticles() {
    particles = [];
    const flowPaths = {
        "f_lms": ["h_lms", "s2_acad", "s1_core", "gw"],
        "f_video": ["h_video", "s2_acad", "s1_core", "gw"],
        "f_admin": ["h_admin", "s3_admn", "s1_core", "gw"],
        "f_stream": ["h_stream", "s4_dorm", "s1_core", "gw"],
        "f_bulk": ["h_bulk", "s4_dorm", "s1_core", "gw"]
    };
    const flowColors = {
        "f_lms": "#059669",
        "f_video": "#0284c7",
        "f_admin": "#2563eb",
        "f_stream": "#d97706",
        "f_bulk": "#dc2626"
    };

    for (let i = 0; i < NUM_PARTICLES; i++) {
        const fkeys = Object.keys(flowPaths);
        const randKey = fkeys[Math.floor(Math.random() * fkeys.length)];
        const p = createParticle(randKey, flowColors[randKey], flowPaths[randKey]);
        p.progress = Math.random();
        p.pathIndex = Math.floor(Math.random() * (p.path.length - 1));
        particles.push(p);
    }
}

let _lastTopologyFrameTs = 0;
function renderTopology(nowTs) {
    if (document.hidden) {
        requestAnimationFrame(renderTopology);
        return;
    }
    if (typeof nowTs === "number" && (nowTs - _lastTopologyFrameTs) < 33) {
        requestAnimationFrame(renderTopology);
        return;
    }
    _lastTopologyFrameTs = typeof nowTs === "number" ? nowTs : performance.now();
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    const isFifo = currentMode === "TRADITIONAL_FIFO";
    const totalDem = Object.values(currentDemands).reduce((a, b) => a + b, 0);
    const isCongested = totalDem > currentLinkCapacity;

    // Compute live Mbps per host/trunk (uses real WinDivert/device live_mbps in LIVE_HOST mode, LP alloc in presets)
    const fm = (telemetryData && telemetryData.flow_metrics) ? telemetryData.flow_metrics : {};
    const flowMbps = (fid) => {
        if (fm[fid] && typeof fm[fid].allocated_mbps === "number") return fm[fid].allocated_mbps;
        return (currentDemands && typeof currentDemands[fid] === "number") ? currentDemands[fid] : 0;
    };
    const hostActualMbps = (hostId) => {
        const hn = nodes[hostId];
        if (!hn || hn.isIdle) return 0;
        if (currentTrafficSource === "LIVE_HOST") {
            const dev = hn.liveDevice;
            if (!dev) return 0;
            const devMbps = (typeof dev.live_mbps === "number" && dev.live_mbps > 0) ? dev.live_mbps : 0;
            if (dev.is_hotspot_client) return devMbps;
            if (dev.is_this_pc) return Math.max(devMbps, flowMbps(hn.fid));
            return devMbps;
        }
        return flowMbps(hn.fid);
    };
    const p1Mbps = hostActualMbps("h_lms") + hostActualMbps("h_video");
    const p2Mbps = hostActualMbps("h_admin");
    const p3Mbps = hostActualMbps("h_stream") + hostActualMbps("h_bulk");
    const uplinkMbps = p1Mbps + p2Mbps + p3Mbps;
    const linkMbpsMap = { p1: p1Mbps, p2: p2Mbps, p3: p3Mbps };

    // 1. Draw Links
    links.forEach(l => {
        const n1 = nodes[l.from];
        const n2 = nodes[l.to];
        ctx.beginPath();
        ctx.moveTo(n1.x, n1.y);
        ctx.lineTo(n2.x, n2.y);

        const isHoveredLink = hoveredEntity && hoveredEntity.type === "link" && hoveredEntity.link === l;

        if (isHoveredLink) {
            ctx.lineWidth = l.isUplink ? 5 : 3.5;
            ctx.strokeStyle = "#0284c7";
        } else if (l.isUplink) {
            ctx.lineWidth = 3;
            ctx.strokeStyle = (isFifo && isCongested) ? "#dc2626" : "#2563eb";
        } else {
            ctx.lineWidth = 1.5;
            ctx.strokeStyle = "#cbd5e1";
        }
        ctx.stroke();

        // Live throughput label on Uplink and trunk ports (p1, p2, p3)
        const midX = (n1.x + n2.x) / 2;
        const midY = (n1.y + n2.y) / 2;
        if (l.isUplink) {
            const upTxt = `${uplinkMbps.toFixed(1)} Mbps`;
            ctx.font = "600 9.5px 'JetBrains Mono', monospace";
            const tw = ctx.measureText(upTxt).width;
            ctx.fillStyle = "rgba(255, 255, 255, 0.92)";
            ctx.fillRect(midX - tw / 2 - 4, midY - 19, tw + 8, 13);
            ctx.fillStyle = (isFifo && isCongested) ? "#dc2626" : "#1d4ed8";
            ctx.textAlign = "center";
            ctx.fillText(upTxt, midX, midY - 9);
            ctx.textAlign = "left";
        } else if (l.label && Object.prototype.hasOwnProperty.call(linkMbpsMap, l.label)) {
            const rate = linkMbpsMap[l.label];
            const txt = `${l.label} · ${rate.toFixed(1)}M`;
            ctx.font = rate > 0.05 ? "600 9px 'JetBrains Mono', monospace" : "9px 'JetBrains Mono', monospace";
            const tw = ctx.measureText(txt).width;
            ctx.fillStyle = "rgba(255, 255, 255, 0.88)";
            ctx.fillRect(midX - tw / 2 - 3, midY - 13, tw + 6, 12);
            ctx.fillStyle = isHoveredLink ? "#0284c7" : (rate > 0.05 ? "#0f172a" : "#64748b");
            ctx.textAlign = "center";
            ctx.fillText(txt, midX, midY - 4);
            ctx.textAlign = "left";
        } else if (l.label) {
            ctx.font = "9px 'JetBrains Mono', monospace";
            ctx.fillStyle = isHoveredLink ? "#0284c7" : "#64748b";
            ctx.fillText(l.label, midX + 3, midY - 3);
        }
    });

    // 2. Animate and Draw Flow Packets (only on active links with real traffic)
    particles.forEach(p => {
        const originHostId = p.path[0];
        const originHost = nodes[originHostId];
        const actualRate = hostActualMbps(originHostId);
        if ((originHost && originHost.isIdle) || actualRate < 0.05) {
            return;
        }

        const fromNode = nodes[p.path[p.pathIndex]];
        const toNode = nodes[p.path[p.pathIndex + 1]];

        if (!fromNode || !toNode) {
            p.pathIndex = 0;
            p.progress = 0;
            p.dropped = false;
            p.dropAlpha = 1.0;
            return;
        }

        p.progress += p.speed;

        // Live data-plane driven packet drop visualization at Host SDN Core / s4
        if (p.pathIndex === 1 && !p.dropped && telemetryData && telemetryData.flow_metrics) {
            const fm = telemetryData.flow_metrics[p.flowId];
            const dropProb = fm ? (fm.loss_pct / 100.0) * 0.25 : 0.0;
            if (dropProb > 0 && Math.random() < dropProb) {
                p.dropped = true;
            }
        }

        if (p.dropped) {
            const currX = fromNode.x + (toNode.x - fromNode.x) * p.progress;
            const currY = fromNode.y + (toNode.y - fromNode.y) * p.progress;

            // Simple small red dot fading out (clean, non-cartoonish)
            ctx.beginPath();
            ctx.arc(currX, currY, 2.5, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(239, 68, 68, ${p.dropAlpha})`;
            ctx.fill();

            p.dropAlpha -= 0.05;
            if (p.dropAlpha <= 0) {
                p.pathIndex = 0;
                p.progress = 0;
                p.dropped = false;
                p.dropAlpha = 1.0;
            }
            return;
        }

        if (p.progress >= 1.0) {
            p.progress = 0;
            p.pathIndex++;
            if (p.pathIndex >= p.path.length - 1) {
                p.pathIndex = 0;
            }
        }

        const currX = fromNode.x + (toNode.x - fromNode.x) * p.progress;
        const currY = fromNode.y + (toNode.y - fromNode.y) * p.progress;

        ctx.beginPath();
        ctx.arc(currX, currY, 3, 0, Math.PI * 2);
        ctx.fillStyle = p.color;
        ctx.fill();
    });

    // 3. Draw Nodes
    Object.values(nodes).forEach(n => {
        ctx.beginPath();
        if (n.type === "switch") {
            // Enterprise switch symbol (clean light box with generous padding)
            const swW = 76;
            const swH = 40;
            ctx.fillStyle = "#ffffff";
            ctx.strokeStyle = "#94a3b8";
            ctx.lineWidth = 1.5;
            drawRoundRect(ctx, n.x - swW / 2, n.y - swH / 2, swW, swH, 5, true, true);

            ctx.fillStyle = "#0f172a";
            ctx.font = "600 10.5px 'Inter', sans-serif";
            ctx.textAlign = "center";
            ctx.fillText(n.name, n.x, n.y - 2, swW - 10);

            ctx.fillStyle = "#64748b";
            ctx.font = "9px 'JetBrains Mono', monospace";
            ctx.fillText(n.sub, n.x, n.y + 11, swW - 10);
        } else if (n.type === "gateway") {
            // Gateway node
            const gwW = 74;
            const gwH = 40;
            ctx.fillStyle = "#ffffff";
            ctx.strokeStyle = "#0284c7";
            ctx.lineWidth = 1.5;
            drawRoundRect(ctx, n.x - gwW / 2, n.y - gwH / 2, gwW, gwH, 5, true, true);

            ctx.fillStyle = "#0f172a";
            ctx.font = "600 10.5px 'Inter', sans-serif";
            ctx.textAlign = "center";
            ctx.fillText(n.name, n.x, n.y - 2, gwW - 10);

            ctx.fillStyle = "#0284c7";
            ctx.font = "9px 'JetBrains Mono', monospace";
            ctx.fillText(`${currentLinkCapacity.toFixed(0)} Mbps`, n.x, n.y + 11, gwW - 10);
        } else {
            // Host endpoint
            ctx.save();
            ctx.arc(n.x, n.y, 8, 0, Math.PI * 2);
            ctx.fillStyle = n.isIdle ? "#f8fafc" : "#ffffff";
            ctx.strokeStyle = n.isIdle ? "#cbd5e1" : n.color;
            ctx.lineWidth = n.isIdle ? 1.5 : 2;
            if (n.isIdle) ctx.setLineDash([3, 2]);
            ctx.fill();
            ctx.stroke();
            ctx.restore();

            // Host text (bounded within canvas width so it never clips)
            const maxLabelW = canvas.width - (n.x + 18);
            ctx.fillStyle = n.isIdle ? "#94a3b8" : "#0f172a";
            ctx.font = n.isIdle ? "500 10px 'Inter', sans-serif" : "600 10.5px 'Inter', sans-serif";
            ctx.textAlign = "left";
            ctx.fillText(n.name, n.x + 14, n.y - 2, maxLabelW);

            ctx.fillStyle = n.isIdle ? "#cbd5e1" : "#64748b";
            ctx.font = "9.5px 'JetBrains Mono', monospace";
            ctx.fillText(n.sub, n.x + 14, n.y + 11, maxLabelW);
        }

        // Highlight ring on hovered node
        if (hoveredEntity && hoveredEntity.type === "node" && hoveredEntity.id === n.id) {
            ctx.save();
            ctx.strokeStyle = "#0284c7";
            ctx.lineWidth = 2.5;
            if (n.type === "switch") {
                drawRoundRect(ctx, n.x - 41, n.y - 23, 82, 46, 7, false, true);
            } else if (n.type === "gateway") {
                drawRoundRect(ctx, n.x - 40, n.y - 23, 80, 46, 7, false, true);
            } else {
                ctx.beginPath();
                ctx.arc(n.x, n.y, 12, 0, Math.PI * 2);
                ctx.stroke();
            }
            ctx.restore();
        }
    });

    requestAnimationFrame(renderTopology);
}

function drawRoundRect(ctx, x, y, width, height, radius, fill, stroke) {
    ctx.beginPath();
    ctx.moveTo(x + radius, y);
    ctx.lineTo(x + width - radius, y);
    ctx.quadraticCurveTo(x + width, y, x + width, y + radius);
    ctx.lineTo(x + width, y + height - radius);
    ctx.quadraticCurveTo(x + width, y + height, x + width - radius, y + height);
    ctx.lineTo(x + radius, y + height);
    ctx.quadraticCurveTo(x, y + height, x, y + height - radius);
    ctx.lineTo(x, y + radius);
    ctx.quadraticCurveTo(x, y, x + radius, y);
    ctx.closePath();
    if (fill) ctx.fill();
    if (stroke) ctx.stroke();
}

// Telemetry Polling & Sync
let isFetching = false;

function applyStatusPayload(data) {
    if (!data || !data.success) return;
    if (data.telemetry) telemetryData = data.telemetry;
    if (data.mode) currentMode = data.mode;
    if (data.traffic_source) currentTrafficSource = data.traffic_source;
    if (data.live_host) latestLiveHost = data.live_host;
    if (data.link_capacity_mbps) {
        currentLinkCapacity = data.link_capacity_mbps;
    } else if (data.telemetry && data.telemetry.link_capacity_mbps) {
        currentLinkCapacity = data.telemetry.link_capacity_mbps;
    }
    if (data.demands) currentDemands = data.demands;
    updateDashboard(data);
}

async function fetchStatus(force = false) {
    if (isFetching && !force) return;
    isFetching = true;
    const reqVersion = stateVersion;
    try {
        const res = await fetch("/api/status");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        // Only apply background poll if no user interaction happened while poll was in flight
        if (force || reqVersion === stateVersion) {
            applyStatusPayload(data);
        }
    } catch (err) {
        console.error("Telemetry sync error:", err);
    } finally {
        isFetching = false;
    }
}

function updateDashboard(data) {
    const t = data.telemetry;
    const isFifo = data.mode === "TRADITIONAL_FIFO";

    // 1. Policy Toggle Sync
    const descText = document.getElementById("policy-desc-text");
    const fifoBtn = document.getElementById("mode-fifo-btn");
    const sdnBtn = document.getElementById("mode-sdn-btn");

    if (isFifo) {
        if (descText) {
            descText.textContent = "Legacy Drop-Tail FIFO";
            descText.title = "Unmanaged single-queue drop-tail FIFO (unprioritized contention)";
        }
        if (fifoBtn) fifoBtn.classList.add("active");
        if (sdnBtn) sdnBtn.classList.remove("active");
    } else {
        if (descText) {
            descText.textContent = "OpenFlow 1.3 + HiGHS LP";
            descText.title = "Centralized OpenFlow 1.3 flow matching with dynamic Linear Programming bandwidth optimization";
        }
        if (sdnBtn) sdnBtn.classList.add("active");
        if (fifoBtn) fifoBtn.classList.remove("active");
    }

    // 2. Metrics Cards
    const valLat = document.getElementById("val-latency");
    const tagLat = document.getElementById("tag-latency");
    const subLat = document.getElementById("sub-latency");

    const valLoss = document.getElementById("val-loss");
    const tagLoss = document.getElementById("tag-loss");
    const subLoss = document.getElementById("sub-loss");

    valLat.textContent = t.avg_acad_latency_ms.toFixed(1);
    valLoss.textContent = t.avg_acad_loss_pct.toFixed(1);

    const dp = data.dataplane_stats || {};
    const lmsJitter = (t.flow_metrics && t.flow_metrics.f_lms) ? t.flow_metrics.f_lms.jitter_ms : 0.0;
    const bufKb = dp.fifo_buffer_occupancy_kb !== undefined ? dp.fifo_buffer_occupancy_kb : 0.0;
    const bufPct = dp.fifo_buffer_pct !== undefined ? dp.fifo_buffer_pct : 0.0;

    if (isFifo && t.is_congested) {
        tagLat.className = "status-tag degraded";
        tagLat.textContent = "Buffer Bloat";
        subLat.textContent = `Switch queue: ${bufKb} KB (${bufPct}%) • Jitter: ${lmsJitter} ms`;

        tagLoss.className = "status-tag degraded";
        tagLoss.textContent = `${t.avg_acad_loss_pct.toFixed(1)}% Loss`;
        subLoss.textContent = `Dropped: ${(dp.total_dropped_packets || 0).toLocaleString()} pkts (FIFO overflow)`;
    } else {
        tagLat.className = "status-tag";
        tagLat.textContent = "Conforming";
        subLat.textContent = `Switch queue: ${bufKb} KB (${bufPct}%) • Jitter: ${lmsJitter} ms`;

        tagLoss.className = "status-tag";
        tagLoss.textContent = `${t.avg_acad_loss_pct.toFixed(2)}%`;
        subLoss.textContent = `Delivered: ${(dp.total_rx_packets || 0).toLocaleString()} pkts via Priority Queues`;
    }

    // Utilization & Dynamic Link Capacity
    const cap = t.link_capacity_mbps || currentLinkCapacity;
    document.getElementById("val-util").textContent = t.total_throughput_mbps.toFixed(2);
    document.getElementById("tag-util").textContent = `${cap.toFixed(1)} Mbps Cap`;
    document.getElementById("bar-util").style.width = `${Math.min(100, t.link_utilization_pct)}%`;
    document.getElementById("sub-util").textContent = `Uplink load: ${t.link_utilization_pct}% • Ingress demand: ${t.total_demand_mbps.toFixed(2)} Mbps`;

    const hdrCap = document.getElementById("header-cap-badge");
    if (hdrCap) hdrCap.textContent = `Uplink Cap: ${cap.toFixed(1)} Mbps`;
    const hdrOs = document.getElementById("header-os-badge");
    if (hdrOs && data.live_host) {
        const isAdmin = Boolean(data.live_host.is_admin);
        const isHs = Boolean(data.live_host.hotspot_active);
        const wd = data.live_host.windivert || {};
        if (wd.active) {
            const pkts = (wd.total_packets_passed || 0) + (wd.total_packets_dropped || 0);
            const dropped = wd.total_packets_dropped || 0;
            hdrOs.textContent = `WinDivert Inline Active (${pkts.toLocaleString()} pkts | ${dropped.toLocaleString()} drop)`;
            hdrOs.style.color = "#059669";
            hdrOs.title = wd.status_message || "WinDivert kernel packet shaper active on Mobile Hotspot";
        } else if (isAdmin && isHs) {
            hdrOs.textContent = "OS QoS: Admin + Hotspot Inline";
            hdrOs.style.color = "#059669";
        } else if (isAdmin) {
            hdrOs.textContent = "OS QoS: Admin (LAN Monitor)";
            hdrOs.style.color = "#0284c7";
        } else {
            hdrOs.textContent = "Run as Admin for Hotspot Shaping";
            hdrOs.style.color = "#d97706";
            hdrOs.title = wd.status_message || "Use run_poc_admin.bat to enable WinDivert inline Hotspot packet shaping";
        }
    }
    const hdrHsDns = document.getElementById("header-hs-dns-badge");
    if (hdrHsDns && data.live_host) {
        const isHs = Boolean(data.live_host.hotspot_active);
        const dnsOk = data.live_host.hotspot_dns_ok;
        if (!isHs) {
            hdrHsDns.textContent = "Hotspot: Off";
            hdrHsDns.style.color = "#64748b";
            hdrHsDns.title = "Windows Mobile Hotspot (192.168.137.1) is not active";
        } else if (dnsOk === true) {
            hdrHsDns.textContent = "Hotspot DNS: OK";
            hdrHsDns.style.color = "#059669";
            hdrHsDns.title = "Windows Mobile Hotspot ICS & DNS proxy (192.168.137.1:53) responding normally";
        } else if (dnsOk === false) {
            hdrHsDns.textContent = "Hotspot DNS: Timeout (Click to Fix)";
            hdrHsDns.style.color = "#dc2626";
            hdrHsDns.style.cursor = "pointer";
            hdrHsDns.title = "192.168.137.1:53 did not answer DNS — click to auto-restart Windows SharedAccess DNS proxy";
            hdrHsDns.onclick = async () => {
                hdrHsDns.textContent = "Hotspot DNS: Repairing...";
                hdrHsDns.style.color = "#d97706";
                try {
                    const r = await fetch("/api/fix_hotspot_dns", { method: "POST" });
                    const j = await r.json();
                    hdrHsDns.textContent = j.dns_ok ? "Hotspot DNS: OK" : "Hotspot DNS: Toggle Hotspot";
                    hdrHsDns.style.color = j.dns_ok ? "#059669" : "#dc2626";
                    hdrHsDns.title = j.message || "";
                } catch (e) {
                    hdrHsDns.textContent = "Hotspot DNS: Retry";
                }
            };
        } else {
            hdrHsDns.textContent = "Hotspot: Active (Checking DNS...)";
            hdrHsDns.style.color = "#0284c7";
            hdrHsDns.style.cursor = "default";
            hdrHsDns.onclick = null;
        }
        if (!isHs || dnsOk === true) {
            hdrHsDns.style.cursor = "default";
            hdrHsDns.onclick = null;
        }
    }
    if (data.lp_policy) updateLpPolicyTable(data.lp_policy);
    if (data.events) updateEventsTable(data.events);
    const allocTitle = document.getElementById("alloc-box-title");
    if (allocTitle) allocTitle.textContent = `Core Uplink Bandwidth Allocation (${cap.toFixed(1)} Mbps Egress Capacity):`;

    // Sync sliders, max ranges & badges dynamically
    const baseMaxMap = { f_lms: 50, f_video: 50, f_admin: 30, f_stream: 80, f_bulk: 80 };
    const capScale = Math.max(0.05, cap / 100.0);
    for (const [fid, baseMax] of Object.entries(baseMaxMap)) {
        const slider = document.getElementById(`slider-${fid}`);
        if (slider) {
            const curVal = (data.demands && data.demands[fid]) ? data.demands[fid] : 0;
            slider.max = Math.max(baseMax * capScale, curVal * 1.25).toFixed(1);
        }
    }

    const capSel = document.getElementById("capacity-select");
    if (capSel && String(Math.round(cap)) !== capSel.value) {
        capSel.value = String(Math.round(cap));
    }

    const modeLbl = document.getElementById("controls-mode-label");
    const srcSub = document.getElementById("traffic-source-sub");
    const scenSel = document.getElementById("scenario-select");
    if (data.traffic_source === "LIVE_HOST") {
        if (modeLbl) {
            modeLbl.textContent = "Live PC Sync";
            modeLbl.style.color = "#059669";
        }
        if (srcSub) srcSub.textContent = "Auto-tracking live Wi-Fi & processes";
        if (scenSel && scenSel.value !== "live_host") scenSel.value = "live_host";
    } else {
        if (modeLbl) {
            modeLbl.textContent = "Manual / Preset";
            modeLbl.style.color = "#0284c7";
        }
        if (srcSub) srcSub.textContent = "Manual / preset demand override active";
    }

    for (const [fid, val] of Object.entries(data.demands || {})) {
        const slider = document.getElementById(`slider-${fid}`);
        const badge = document.getElementById(`badge-${fid}`);
        if (slider && document.activeElement !== slider) {
            slider.value = Math.min(parseFloat(slider.max), val);
        }
        if (badge) badge.textContent = `${val.toFixed(2)} Mbps`;
    }

    // LP Solver
    if (data.lp_result) {
        document.getElementById("val-solver").textContent = data.lp_result.solve_time_ms.toFixed(1);
        document.getElementById("val-objective").textContent = data.lp_result.objective_value.toFixed(1);
    }

    // 3. Allocation Bar
    updateAllocationBar(data.lp_result);

    // 4. Flow Allocation Tags & Scaled SLA Descriptions
    if (data.lp_result && data.lp_result.flows) {
        data.lp_result.flows.forEach(fl => {
            const allocEl = document.getElementById(`alloc-${fl.flow_id}`);
            if (allocEl) {
                if (isFifo) {
                    const actualThroughput = t.flow_metrics[fl.flow_id] ? t.flow_metrics[fl.flow_id].throughput : fl.demand;
                    const lossPct = t.flow_metrics[fl.flow_id] ? t.flow_metrics[fl.flow_id].loss_pct : 0.0;
                    allocEl.textContent = `${actualThroughput.toFixed(2)} Mbps (${lossPct}% loss)`;
                    allocEl.style.color = "#dc2626";
                } else {
                    allocEl.textContent = `${fl.allocated.toFixed(2)} Mbps (${fl.satisfaction_pct}%)`;
                    allocEl.style.color = "#0284c7";
                }
            }
            const slaEl = document.getElementById(`sla-${fl.flow_id}`);
            if (slaEl) {
                if (fl.category === "academic") {
                    slaEl.textContent = `SLA: Min ${fl.min_guarantee.toFixed(1)} Mbps Floor (Queue 1)`;
                } else if (fl.category === "admin") {
                    slaEl.textContent = `SLA: Min ${fl.min_guarantee.toFixed(1)} Mbps Floor (Queue 2)`;
                } else {
                    const mNum = fl.flow_id === "f_stream" ? 4 : 5;
                    slaEl.textContent = `SLA: Max ${fl.max_cap.toFixed(1)} Mbps Cap (Meter #${mNum})`;
                }
            }
        });
    }

    // 5. OpenFlow Flow Table
    updateFlowTable(data.flow_table, isFifo);

    // 6. Math & OpenFlow Wire Protocol Debug Output
    updateMathLog(data.lp_result, data.ofp_channel, data.dataplane_stats);

    // 7. Live Host Wi-Fi & Active Windows Socket Table
    updateLiveHostPanel(data.live_host, data.ofp_channel, isFifo);

    // 8. Live OpenFlow 1.3 Meter Table & Switch Buffers
    updateMeterTable(data.meter_table, isFifo);
}

function updateAllocationBar(lpResult) {
    const bar = document.getElementById("segmentedBar");
    bar.innerHTML = "";
    if (!lpResult || !lpResult.flows) return;

    const totalCap = lpResult.link_capacity_mbps;
    let sumAlloc = 0;

    lpResult.flows.forEach(fl => {
        const alloc = fl.allocated;
        sumAlloc += alloc;
        const pct = (alloc / totalCap) * 100.0;
        if (pct > 0) {
            const seg = document.createElement("div");
            seg.className = "alloc-segment";
            seg.style.width = `${pct}%`;
            seg.style.background = fl.color;
            seg.title = `${fl.name}: ${alloc.toFixed(2)} Mbps (${pct.toFixed(1)}%)`;
            if (pct >= 5.5) {
                seg.textContent = alloc >= 1.0 ? `${alloc.toFixed(1)}M` : `${alloc.toFixed(2)}M`;
            } else {
                seg.textContent = "";
            }

            // Rich interactive tooltip on hover
            seg.addEventListener("mouseenter", (e) => {
                const dem = fl.demand;
                const isAcad = fl.category === "academic" || fl.category === "admin";
                const badgeClass = fl.priority_weight >= 4 ? "badge-green" : (fl.priority_weight >= 3 ? "badge-blue" : (fl.priority_weight >= 1 ? "badge-amber" : "badge-red"));
                const hostKey = fl.flow_id.replace("f_", "h_");
                const hostNote = nodeMeta[hostKey] ? nodeMeta[hostKey].note : "Dynamic LP slice allocation.";

                const html = `
                    <div class="tt-header">
                        <span class="tt-title">${fl.name} Slice</span>
                        <span class="tt-badge ${badgeClass}">${alloc.toFixed(1)} Mbps (${pct.toFixed(1)}%)</span>
                    </div>
                    <div class="tt-row"><span>Service Class:</span><strong>${fl.category.toUpperCase()} (Weight ${fl.priority_weight})</strong></div>
                    <div class="tt-row"><span>Ingress Demand:</span><strong>${dem.toFixed(1)} Mbps</strong></div>
                    <div class="tt-row"><span>Guaranteed Floor:</span><strong>${fl.min_guarantee.toFixed(1)} Mbps</strong></div>
                    <div class="tt-row"><span>Satisfaction Rate:</span><strong style="color:${fl.satisfaction_pct === 100 ? '#059669' : '#d97706'}">${fl.satisfaction_pct.toFixed(1)}%</strong></div>
                    <div class="tt-row"><span>Enforcement:</span><strong>${currentMode === "SDN_LP" ? (isAcad ? 'Dedicated Queue 1' : 'Meter Band Throttled') : 'FIFO Drop-Tail Contention'}</strong></div>
                    <div class="tt-desc">${hostNote}</div>
                `;
                showTooltip(e, html);
            });

            seg.addEventListener("mousemove", (e) => {
                positionTooltip(e);
            });

            seg.addEventListener("mouseleave", () => {
                hideTooltip();
            });

            bar.appendChild(seg);
        }
    });

    document.getElementById("alloc-stats-text").textContent = `Allocated: ${sumAlloc.toFixed(1)} / ${totalCap.toFixed(1)} Mbps`;
}

function updateFlowTable(flows, isFifo) {
    const tbody = document.getElementById("flow-table-body");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (isFifo) {
        const fifoEntry = (flows && flows[0]) ? flows[0] : { packets: 0, bytes_mb: 0 };
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td><span class="tag-cell">dl_type=0x0800 (IPv4)</span></td>
            <td><span class="mono">1</span></td>
            <td>output:NORMAL (Default FIFO buffer)</td>
            <td><span class="mono" style="color:#ef4444;">None (Unmetered)</span></td>
            <td>Contention</td>
            <td><span class="mono">Packets: ${fifoEntry.packets.toLocaleString()} • ${fifoEntry.bytes_mb.toFixed(2)} MB</span></td>
            <td><span class="status-tag degraded">Tail Drop Active</span></td>
        `;
        tbody.appendChild(tr);
        return;
    }

    if (!flows) return;

    flows.forEach(f => {
        const tr = document.createElement("tr");
        const isAcademic = f.category === "academic" || f.category === "admin";
        const stateTag = isAcademic
            ? `<span class="status-tag">Conforming</span>`
            : `<span class="status-tag neutral">Rate-Limited</span>`;
        const rateMbps = (f.rate_mbps !== undefined) ? f.rate_mbps : (f.bytes_mb / 18.5);

        tr.innerHTML = `
            <td><span class="tag-cell">${f.match}</span></td>
            <td><span class="mono" style="font-weight:600;">${f.priority}</span></td>
            <td><span class="tag-cell">${f.action}</span></td>
            <td><span class="mono">Meter #${f.meter_id}</span></td>
            <td><span class="mono">${rateMbps.toFixed(1)} Mbps</span></td>
            <td><span class="mono">Packets: ${f.packets.toLocaleString()} • ${f.bytes_mb.toFixed(2)} MB</span></td>
            <td>${stateTag}</td>
        `;
        tbody.appendChild(tr);
    });
}

function updateMathLog(lpResult, ofpChannel, dpStats) {
    const debugBox = document.getElementById("lp-matrix-debug");
    if (!lpResult) return;

    let log = `Solver Method     : ${lpResult.solver_method}\n`;
    log += `Solve Execution   : ${lpResult.solve_time_ms} ms\n`;
    log += `Optimal Utility   : Z* = ${lpResult.objective_value}\n`;
    log += `Uplink Aggregate  : ${lpResult.total_allocated_mbps} / ${lpResult.link_capacity_mbps} Mbps\n`;
    log += `Decision Vector b*:\n`;
    if (lpResult.flows) {
        lpResult.flows.forEach(fl => {
            log += `  flow_id=${fl.flow_id.padEnd(8)} alloc=${fl.allocated.toFixed(1).padStart(5)} Mbps  (demand=${fl.demand.toFixed(1).padStart(5)}M, priority_weight=${fl.priority_weight})\n`;
        });
    }

    if (dpStats) {
        log += `\n--- Live UDP Socket Data Plane Telemetry ---\n`;
        log += `Data Plane Engine : ${dpStats.engine}\n`;
        log += `Host SDN Core Socket  : 127.0.0.1:${dpStats.switch_udp_port} -> Gateway Socket 127.0.0.1:${dpStats.gateway_udp_port}\n`;
        log += `Packet Counters   : Matched=${dpStats.total_matched_packets.toLocaleString()} | Delivered=${dpStats.total_rx_packets.toLocaleString()} | Dropped=${dpStats.total_dropped_packets.toLocaleString()}\n`;
        log += `FIFO Buffer Depth : ${dpStats.fifo_buffer_occupancy_kb} / ${dpStats.fifo_buffer_capacity_kb} KB (${dpStats.fifo_buffer_pct}%)\n`;
    }

    if (ofpChannel && ofpChannel.recent_wire_log) {
        log += `\n--- OpenFlow 1.3 TCP Control Channel (${ofpChannel.endpoint} | DPID ${ofpChannel.dpid}) ---\n`;
        ofpChannel.recent_wire_log.slice(-6).forEach(entry => {
            log += `  [${entry.timestamp}] ${entry.direction.padEnd(10)} ${entry.msg_type.padEnd(22)} xid=${String(entry.xid).padEnd(4)} (${entry.length}B) ${entry.summary}\n`;
        });
    }

    debugBox.textContent = log;
}

// Mode Switching
async function switchMode(mode) {
    stateVersion++;
    try {
        const res = await fetch("/api/set_mode", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode: mode })
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error setting mode:", err);
    }
}
window.switchMode = switchMode;

// Sliders (Debounced)
function onSliderChange() {
    stateVersion++;
    clearTimeout(sliderDebounceTimer);

    const flows = ["f_lms", "f_video", "f_admin", "f_stream", "f_bulk"];
    const demands = {};
    flows.forEach(fid => {
        const val = parseFloat(document.getElementById(`slider-${fid}`).value) || 0.0;
        demands[fid] = val;
        document.getElementById(`badge-${fid}`).textContent = `${val.toFixed(2)} Mbps`;
    });

    currentDemands = demands;
    currentTrafficSource = "MANUAL";

    sliderDebounceTimer = setTimeout(async () => {
        try {
            const res = await fetch("/api/set_demands", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ demands: demands })
            });
            const data = await res.json();
            applyStatusPayload(data);
        } catch (err) {
            console.error("Error setting demands:", err);
        }
    }, 120);
}
window.onSliderChange = onSliderChange;

// Scenario Select Dropdown
async function onScenarioSelectChange(scenarioName) {
    stateVersion++;
    try {
        const res = await fetch("/api/set_scenario", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ scenario: scenarioName })
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error setting scenario:", err);
    }
}
window.onScenarioSelectChange = onScenarioSelectChange;

async function onCapacitySelectChange(capVal) {
    stateVersion++;
    try {
        const res = await fetch("/api/set_capacity", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ capacity_mbps: parseFloat(capVal) })
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error setting link capacity:", err);
    }
}
window.onCapacitySelectChange = onCapacitySelectChange;

// Tab Switching
function openTab(tabId) {
    document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
    document.querySelectorAll(".tab-item").forEach(b => b.classList.remove("active"));

    const target = document.getElementById(tabId);
    if (target) target.classList.add("active");

    const clickedBtn = Array.from(document.querySelectorAll(".tab-item")).find(b => b.getAttribute("onclick").includes(tabId));
    if (clickedBtn) clickedBtn.classList.add("active");
}
window.openTab = openTab;

// 50-Trial Benchmark
async function executeBenchmark() {
    const modal = document.getElementById("benchmarkModal");
    const modalBody = document.getElementById("benchmark-modal-body");
    modalBody.innerHTML = `
        <div class="empty-state">
            <p>Executing 50 paired simulation iterations...</p>
        </div>
    `;
    modal.classList.add("show");

    try {
        const res = await fetch("/api/run_benchmark", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ trials: 50 })
        });
        const data = await res.json();
        if (data.success) {
            renderBenchmarkResults(data.benchmark, modalBody);
            // Also update tab
            const tabContainer = document.getElementById("benchmark-results-container");
            renderBenchmarkResults(data.benchmark, tabContainer);
        }
    } catch (err) {
        modalBody.innerHTML = `<p style="color:#ef4444;">Error executing evaluation: ${err.message}</p>`;
    }
}
window.executeBenchmark = executeBenchmark;

function renderBenchmarkResults(b, targetEl) {
    if (!targetEl) return;
    const m = b.metrics;
    targetEl.innerHTML = `
        <div class="bench-metrics-row">
            <div class="bench-metric-card">
                <h4>Priority RTT Latency</h4>
                <div class="bench-stat-val">${m.academic_lms_latency_ms.sdn_lp_controller}</div>
                <div class="bench-stat-sub">FIFO Baseline: ${m.academic_lms_latency_ms.traditional_fifo}</div>
                <div class="bench-stat-diff">&Delta; ${m.academic_lms_latency_ms.improvement}</div>
            </div>

            <div class="bench-metric-card">
                <h4>Priority Packet Drop</h4>
                <div class="bench-stat-val">${m.packet_loss_rate_pct.sdn_lp_controller}</div>
                <div class="bench-stat-sub">FIFO Baseline: ${m.packet_loss_rate_pct.traditional_fifo}</div>
                <div class="bench-stat-diff">&Delta; ${m.packet_loss_rate_pct.improvement}</div>
            </div>

            <div class="bench-metric-card">
                <h4>Throughput Fulfillment</h4>
                <div class="bench-stat-val">${m.allocated_throughput_mbps.sdn_lp_controller}</div>
                <div class="bench-stat-sub">FIFO Baseline: ${m.allocated_throughput_mbps.traditional_fifo}</div>
                <div class="bench-stat-diff">Guaranteed QoS Floor</div>
            </div>
        </div>

        <div class="bench-summary-box">
            <strong>Evaluation Summary (50 Trials):</strong>
            <p style="margin-top: 4px;">${b.summary}</p>
        </div>
    `;
}

function closeBenchmarkModal() {
    document.getElementById("benchmarkModal").classList.remove("show");
}
window.closeBenchmarkModal = closeBenchmarkModal;

document.addEventListener("DOMContentLoaded", () => {
    initParticles();
    renderTopology();
    fetchStatus();
    pollTimer = setInterval(fetchStatus, 1500);

    // Canvas Hover & Mobile Touch Listeners
    canvas.addEventListener("mousemove", onCanvasMouseMove);
    canvas.addEventListener("mouseleave", onCanvasMouseLeave);
    canvas.addEventListener("touchstart", (e) => {
        if (e.touches && e.touches.length > 0) {
            const touch = e.touches[0];
            onCanvasMouseMove({
                clientX: touch.clientX,
                clientY: touch.clientY
            });
        }
    }, { passive: true });
});


// ============================================================================
// LIVE HOST NETWORK MONITOR & REAL TCP PAYLOAD SHAPER FUNCTIONS
// ============================================================================

function updateLiveHostPanel(liveHost, ofpChannel, isFifo) {
    if (!liveHost) return;

    const nicNameEl = document.getElementById("live-nic-name");
    const nicRateEl = document.getElementById("live-nic-rate");
    const rttEl = document.getElementById("live-internet-rtt");
    const ofpEl = document.getElementById("live-ofp-endpoint");
    const subEl = document.getElementById("live-nic-subtitle");
    const floodBtn = document.getElementById("btn-live-flood");
    const countDevEl = document.getElementById("count-lan-devices");
    const countSockEl = document.getElementById("count-pc-sockets");

    const wlan = liveHost.wlan_info || {};
    const ssid = wlan.ssid || "Wi-Fi";
    const signalStr = wlan.signal ? ` • Signal ${wlan.signal}` : "";
    const radioStr = wlan.radio_type ? ` (${wlan.radio_type})` : "";

    if (nicNameEl) {
        nicNameEl.textContent = `${ssid}: ${liveHost.nic_ipv4}${signalStr}`;
    }
    if (nicRateEl) {
        if (liveHost.flood_active) {
            nicRateEl.textContent = `${liveHost.flood_total_mbps.toFixed(1)}M TCP + ${liveHost.total_nic_mbps.toFixed(2)}M Wi-Fi`;
            nicRateEl.style.color = "#0284c7";
        } else {
            nicRateEl.textContent = `${liveHost.total_nic_mbps.toFixed(2)} Mbps (${liveHost.packets_per_sec} pkt/s)`;
            nicRateEl.style.color = "#0f172a";
        }
    }
    if (rttEl) {
        const gwStr = liveHost.gateway_ip ? `GW ${liveHost.gateway_ip} • ` : "";
        rttEl.textContent = `${gwStr}WAN ${liveHost.internet_rtt_ms.toFixed(1)} ms`;
    }
    if (ofpEl && ofpChannel) {
        ofpEl.textContent = `${ofpChannel.endpoint} (${ofpChannel.messages_exchanged} PDUs)`;
    }

    const lanDevices = liveHost.lan_devices || [];
    if (countDevEl) countDevEl.textContent = lanDevices.length;
    if (countSockEl) countSockEl.textContent = liveHost.active_connections_count || 0;

    if (subEl) {
        const desc = wlan.description || liveHost.nic_name;
        const ch = wlan.channel ? ` • Ch ${wlan.channel}` : "";
        subEl.textContent = `SSID: ${ssid}${radioStr}${ch} • ${desc} • ${lanDevices.length} Connected Devices on ${liveHost.gateway_ip || 'Local Gateway'}`;
    }
    if (floodBtn) {
        if (liveHost.flood_active) {
            floodBtn.textContent = "Stop TCP Flood";
            floodBtn.style.background = "#dc2626";
        } else {
            floodBtn.textContent = "Start TCP Flood";
            floodBtn.style.background = "";
        }
    }

    // 1. Update Connected Wi-Fi / LAN Devices Table
    const devTbody = document.getElementById("live-devices-body");
    if (devTbody && !(devTbody.contains(document.activeElement) && document.activeElement.tagName === "INPUT")) {
        devTbody.innerHTML = "";
        if (lanDevices.length === 0) {
            devTbody.innerHTML = `<tr><td colspan="4" class="mono" style="text-align:center;color:#64748b;">Scanning Wi-Fi subnet for devices... Click "Scan Wi-Fi" to probe.</td></tr>`;
        } else {
            lanDevices.forEach(d => {
                const tr = document.createElement("tr");
                const isBlocked = d.status === "BLOCKED" || d.flow_id === "BLOCK";
                const tagColor = isBlocked ? "degraded" : (d.is_gateway ? "neutral" : "");
                const liveRateBadge = (typeof d.live_mbps === "number" && d.live_mbps > 0) ? ` • ${d.live_mbps.toFixed(1)}M` : "";
                const statusText = isBlocked ? "BLOCKED" : `ONLINE • ${d.rtt_ms}ms${liveRateBadge}`;
                const devTitle = d.device_name || d.vendor;
                const safeTitle = devTitle.replace(/'/g, "");
                const hsBadgeHtml = d.is_hotspot_client
                    ? `<span class="status-tag" style="font-size:9px;padding:1px 5px;margin-left:4px;white-space:nowrap;">HOTSPOT</span>`
                    : "";
                const editBtnHtml = (!d.is_gateway && !d.is_self)
                    ? `${hsBadgeHtml}<button onclick="promptDeviceBrand('${d.mac}', '${d.ip}', '${safeTitle}')" class="device-name-edit-btn" title="Set phone brand name (for phones using Randomized MAC)">[Name]</button>`
                    : "";

                let qosCellHtml = "";
                if (d.is_gateway) {
                    qosCellHtml = `<span class="tag-cell" style="white-space:nowrap;">${d.qos_slice}</span>`;
                } else {
                    const curFlow = d.flow_id || "f_lms";
                    const policyOpts = [
                        { val: "f_lms", label: "Q1 • Web (5.0)" },
                        { val: "f_video", label: "Q1 • Video (4.5)" },
                        { val: "f_admin", label: "Q2 • Services (3.0)" },
                        { val: "f_stream", label: "M4 • Stream Cap" },
                        { val: "f_bulk", label: "M5 • Bulk Cap" },
                        { val: "BLOCK", label: "DROP • Block IP" }
                    ];
                    const optsHtml = policyOpts.map(o =>
                        `<option value="${o.val}" ${o.val === curFlow ? "selected" : ""}>${o.label}</option>`
                    ).join("");
                    const capVal = (d.custom_rate_mbps && d.custom_rate_mbps > 0) ? d.custom_rate_mbps : "";
                    const ipId = d.ip.replace(/\./g, "_");
                    const customRateHtml = !d.is_self ? `
                        <div class="device-rate-controls">
                            <input type="number" step="0.5" min="0" max="500" id="dev-rate-${ipId}" value="${capVal}" placeholder="Auto Mbps" class="device-qos-select device-rate-input mono" title="Custom WinDivert rate cap in Mbps for ${d.ip} (leave blank or 0 for Auto/LP)" onkeydown="if(event.key==='Enter')applyDeviceRateCap('${d.ip}')">
                            <button onclick="applyDeviceRateCap('${d.ip}')" class="device-qos-test-btn device-rate-set-btn" title="Apply custom Mbps cap to ${d.ip}">Set</button>
                        </div>
                    ` : "";
                    qosCellHtml = `
                        <div class="device-qos-controls">
                            <select onchange="onDevicePolicyChange('${d.ip}', this.value)" class="device-qos-select mono ${isBlocked ? 'blocked' : ''}" title="Assign OpenFlow QoS Queue, Meter Cap, or Drop Rule to ${d.ip}">
                                ${optsHtml}
                            </select>
                            <button onclick="runDeviceTransferTest('${d.ip}', '${curFlow}', '${safeTitle}')" class="device-qos-test-btn" title="Transmit a real 512 KB TCP payload shaped by ${d.ip}'s active OpenFlow policy">Test</button>
                        </div>
                        ${customRateHtml}
                    `;
                }

                const appsList = Array.isArray(d.active_apps) && d.active_apps.length > 0
                    ? d.active_apps
                    : (d.is_gateway ? ["WAN Fiber"] : (d.is_self ? ["SDN Controller"] : ["HTTPS / QUIC"]));
                const appsPillsHtml = appsList.slice(0, 2).map(appName => {
                    const isIsolated = appName === "HTTPS / QUIC";
                    const pillCls = isIsolated ? "app-service-pill muted" : (d.is_self ? "app-service-pill active-app" : "app-service-pill");
                    const clickAttr = d.is_self
                        ? `onclick="switchLiveView('sockets')" style="cursor:pointer;" title="Click to inspect live sockets for ${appName}"`
                        : `title="${isIsolated ? 'Encrypted Wi-Fi Client Traffic (Connect phone to Laptop Hotspot for deep packet app inspection)' : 'Detected service on ' + d.ip}"`;
                    return `<span class="${pillCls}" ${clickAttr}>${appName}</span>`;
                }).join("");

                tr.innerHTML = `
                    <td class="col-dev-name">
                        <div class="dev-title-row">
                            <strong class="dev-title-text" title="${devTitle}">${devTitle}</strong>${editBtnHtml}
                        </div>
                        <span class="mono dev-sub-text" title="MAC: ${d.mac} • ${d.hostname}">${d.mac}</span>
                    </td>
                    <td class="col-dev-apps">
                        <div class="dev-apps-wrap">${appsPillsHtml}</div>
                    </td>
                    <td class="col-dev-ip">
                        <span class="mono dev-ip-text">${d.ip}</span>
                        <span class="status-tag ${tagColor}" style="white-space:nowrap;font-size:9.5px;padding:1px 5px;margin-top:2px;display:inline-block;">${statusText}</span>
                    </td>
                    <td class="col-dev-qos">${qosCellHtml}</td>
                `;
                devTbody.appendChild(tr);
            });
        }
    }

    // 2. Dynamically map discovered Wi-Fi devices onto the Topology Canvas nodes & Slider pills when in LIVE_HOST mode
    const presetLabels = {
        h_lms: { name: "Web & Cloud", sub: "10.0.1.15", pill: "TCP 443 • W: 5.0" },
        h_video: { name: "Video/VoIP", sub: "10.0.1.25", pill: "UDP 3478 • W: 4.5" },
        h_admin: { name: "Workstation", sub: "10.0.2.10", pill: "TCP 8443 • W: 3.0" },
        h_stream: { name: "HD Stream", sub: "10.0.3.50", pill: "TCP/QUIC • W: 1.0" },
        h_bulk: { name: "Bulk Sync", sub: "10.0.3.80", pill: "TCP/UDP • W: 0.5" }
    };
    const flowKeys = ["f_lms", "f_video", "f_admin", "f_stream", "f_bulk"];
    const weights = { f_lms: "5.0", f_video: "4.5", f_admin: "3.0", f_stream: "1.0", f_bulk: "0.5" };

    if (currentTrafficSource === "LIVE_HOST" && lanDevices.length > 0) {
        if (liveHost.gateway_ip) {
            nodes.gw.sub = liveHost.gateway_ip;
        }
        const hostNodeKeys = ["h_lms", "h_video", "h_admin", "h_stream", "h_bulk"];
        const nonGwDevices = lanDevices.filter(d => !d.is_gateway);
        hostNodeKeys.forEach((hKey, idx) => {
            const fid = flowKeys[idx];
            const pillEl = document.getElementById(`pill-${fid}`);
            if (idx < nonGwDevices.length) {
                const dev = nonGwDevices[idx];
                const lastOctet = dev.ip.split(".").pop();
                const isHs = Boolean(dev.is_hotspot_client);
                let shortBrand = (dev.device_name || dev.vendor || "Device")
                    .replace(/\s*\[Hotspot\]/gi, "")
                    .replace(/\s*\(\.\d+\)$/, "")
                    .trim();
                if (dev.is_self || shortBrand.includes("(Host PC)")) shortBrand = "This PC";
                else if (shortBrand.includes("Android / iOS")) shortBrand = "Phone";
                else if (shortBrand.length > 16) shortBrand = shortBrand.slice(0, 15).trim() + "…";
                const label = isHs ? `${shortBrand} [HS]` : `${shortBrand} (.${lastOctet})`;
                nodes[hKey].name = label;
                nodes[hKey].sub = dev.ip;
                nodes[hKey].liveDevice = dev;
                nodes[hKey].isIdle = false;
                if (pillEl) {
                    pillEl.textContent = `${label} • W: ${weights[fid]}`;
                }
            } else {
                nodes[hKey].name = "No Device";
                nodes[hKey].sub = "Idle Slot";
                nodes[hKey].liveDevice = null;
                nodes[hKey].isIdle = true;
                if (pillEl && presetLabels[hKey]) {
                    pillEl.textContent = presetLabels[hKey].pill;
                }
            }
        });
    } else {
        nodes.gw.sub = "10.0.0.1";
        for (const [hKey, defInfo] of Object.entries(presetLabels)) {
            nodes[hKey].name = defInfo.name;
            nodes[hKey].sub = defInfo.sub;
            nodes[hKey].liveDevice = null;
            nodes[hKey].isIdle = false;
            const fid = hKey.replace("h_", "f_");
            const pillEl = document.getElementById(`pill-${fid}`);
            if (pillEl) pillEl.textContent = defInfo.pill;
        }
    }

    // 3. Update Active PC Sockets Table
    const tbody = document.getElementById("live-connections-body");
    if (!tbody || !liveHost.classified_connections) return;

    tbody.innerHTML = "";
    if (liveHost.classified_connections.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="mono" style="text-align:center;color:#64748b;">No active external sockets detected</td></tr>`;
        return;
    }

    liveHost.classified_connections.slice(0, 18).forEach(c => {
        const tr = document.createElement("tr");
        const isAcad = c.category === "academic" || c.category === "admin";
        const badgeCls = isFifo
            ? "status-tag degraded"
            : (isAcad ? "status-tag" : "status-tag neutral");
        const qLabel = isFifo
            ? "FIFO Shared Buffer"
            : `${c.queue} • ${c.meter}`;
        const svcBadge = c.service ? `<span class="app-service-pill active-app" style="margin-left:5px;">${c.service}</span>` : "";

        tr.innerHTML = `
            <td>
                <strong>${c.process}</strong> <span class="mono" style="color:#64748b;font-size:10.5px;">(${c.pid})</span>
                ${svcBadge}
            </td>
            <td><span class="mono">${c.protocol} ${c.remote_endpoint}</span></td>
            <td><span class="tag-cell">${c.flow_name} (P${c.priority})</span></td>
            <td><span class="${badgeCls}">${qLabel}</span></td>
        `;
        tbody.appendChild(tr);
    });
}

function switchLiveView(viewName) {
    const devView = document.getElementById("live-devices-view");
    const sockView = document.getElementById("live-sockets-view");
    const devBtn = document.getElementById("subtab-devices-btn");
    const sockBtn = document.getElementById("subtab-sockets-btn");

    if (viewName === "devices") {
        if (devView) devView.style.display = "block";
        if (sockView) sockView.style.display = "none";
        if (devBtn) devBtn.classList.add("active");
        if (sockBtn) sockBtn.classList.remove("active");
    } else {
        if (devView) devView.style.display = "none";
        if (sockView) sockView.style.display = "block";
        if (sockBtn) sockBtn.classList.add("active");
        if (devBtn) devBtn.classList.remove("active");
    }
}
window.switchLiveView = switchLiveView;

async function triggerLanScan() {
    const btn = document.getElementById("btn-scan-lan");
    if (btn) {
        btn.textContent = "Scanning...";
        btn.disabled = true;
    }
    try {
        const res = await fetch("/api/scan_lan_devices", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
        });
        const data = await res.json();
        switchLiveView("devices");
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error scanning LAN devices:", err);
    } finally {
        if (btn) {
            btn.textContent = "Scan Wi-Fi";
            btn.disabled = false;
        }
    }
}
window.triggerLanScan = triggerLanScan;

async function runRealTransfer(flowId, flowLabel) {
    const box = document.getElementById("live-transfer-result-box");
    if (!box) return;

    box.innerHTML = `
        <div class="transfer-placeholder" style="color:#0284c7;font-weight:600;">
            Transmitting real 512 KB binary TCP socket payload for <strong>${flowLabel}</strong> (${flowId}) through active switch pipeline...
        </div>
    `;

    try {
        stateVersion++;
        const res = await fetch("/api/live_transfer", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ flow_id: flowId, payload_kb: 512 })
        });
        const data = await res.json();
        if (data.success && data.transfer) {
            applyStatusPayload(data);
            const tr = data.transfer;
            const isFast = tr.wall_clock_time_ms < 250 && tr.tcp_retransmissions === 0;
            const color = isFast ? "#059669" : (tr.mode === "TRADITIONAL_FIFO" ? "#dc2626" : "#d97706");

            box.innerHTML = `
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong style="font-size:12.5px;color:#0f172a;">${flowLabel} (${tr.payload_kb} KB Real TCP Payload)</strong>
                    <span class="status-tag ${isFast ? '' : 'degraded'}">${tr.qos_treatment}</span>
                </div>
                <div class="transfer-result-grid">
                    <div class="transfer-stat-box">
                        <span>Wall-Clock Time</span>
                        <strong style="color:${color};">${tr.wall_clock_time_ms} ms</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>Queue Wait Delay</span>
                        <strong>${tr.queue_wait_ms} ms</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>Achieved Speed</span>
                        <strong style="color:${color};">${tr.achieved_throughput_mbps} Mbps</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>TCP Retransmits</span>
                        <strong>${tr.tcp_retransmissions} pkts</strong>
                    </div>
                </div>
            `;
        }
    } catch (err) {
        box.innerHTML = `<div class="transfer-placeholder" style="color:#dc2626;">Transfer error: ${err.message}</div>`;
    }
}
window.runRealTransfer = runRealTransfer;

async function runDualLiveComparison() {
    const box = document.getElementById("live-transfer-result-box");
    if (!box) return;

    box.innerHTML = `
        <div class="transfer-placeholder" style="color:#0284c7;font-weight:600;">
            Running paired 512 KB real TCP socket transfers: <strong>Priority Web &amp; Cloud (f_lms)</strong> vs <strong>Bulk &amp; File Sync (f_bulk)</strong>...
        </div>
    `;

    try {
        stateVersion++;
        const r1 = await fetch("/api/live_transfer", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ flow_id: "f_lms", payload_kb: 512 })
        });
        if (!r1.ok) throw new Error(`HTTP ${r1.status} on Priority transfer`);
        const resLms = await r1.json();

        const r2 = await fetch("/api/live_transfer", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ flow_id: "f_bulk", payload_kb: 512 })
        });
        if (!r2.ok) throw new Error(`HTTP ${r2.status} on Bulk transfer`);
        const resBulk = await r2.json();

        if (resLms.success && resBulk.success) {
            applyStatusPayload(resBulk);
            const lms = resLms.transfer;
            const bulk = resBulk.transfer;
            const isFifo = lms.mode === "TRADITIONAL_FIFO";

            box.innerHTML = `
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
                    <strong style="font-size:12px;">Concurrent Live 512 KB TCP Transfer Result (${isFifo ? 'Legacy Drop-Tail FIFO' : 'OpenFlow 1.3 SDN + LP'})</strong>
                    <span class="mono" style="font-size:11px;color:${isFifo ? '#dc2626' : '#059669'};">
                        ${isFifo ? 'Both flows stalled by FIFO bufferbloat!' : 'Priority Web completes in fast-lane while Bulk is meter-throttled!'}
                    </span>
                </div>
                <div class="transfer-result-grid" style="grid-template-columns: 1fr 1fr;">
                    <div class="transfer-stat-box" style="border-left:3px solid #059669;">
                        <span>Priority Web Payload (512 KB TCP)</span>
                        <strong style="color:${isFifo ? '#dc2626' : '#059669'};">${lms.wall_clock_time_ms} ms (${lms.achieved_throughput_mbps} Mbps)</strong>
                        <span style="text-transform:none;margin-top:2px;">Queue wait: ${lms.queue_wait_ms} ms • Retransmits: ${lms.tcp_retransmissions}</span>
                    </div>
                    <div class="transfer-stat-box" style="border-left:3px solid #dc2626;">
                        <span>Bulk File Download (512 KB TCP)</span>
                        <strong style="color:#d97706;">${bulk.wall_clock_time_ms} ms (${bulk.achieved_throughput_mbps} Mbps)</strong>
                        <span style="text-transform:none;margin-top:2px;">Queue wait: ${bulk.queue_wait_ms} ms • Meter cap: ${bulk.allocated_limit_mbps} Mbps</span>
                    </div>
                </div>
            `;
        }
    } catch (err) {
        box.innerHTML = `<div class="transfer-placeholder" style="color:#dc2626;">Comparison error: ${err.message}</div>`;
    }
}
window.runDualLiveComparison = runDualLiveComparison;

async function toggleLiveFlood() {
    try {
        const res = await fetch("/api/toggle_live_flood", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error toggling live TCP flood:", err);
    }
}
window.toggleLiveFlood = toggleLiveFlood;

async function syncFromHostTraffic() {
    try {
        const res = await fetch("/api/sync_host_traffic", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error syncing host traffic:", err);
    }
}
window.syncFromHostTraffic = syncFromHostTraffic;

function updateMeterTable(meters, isFifo) {
    const tbody = document.getElementById("meter-table-body");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (isFifo || !meters || meters.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="7" class="mono" style="text-align:center;color:#ef4444;">
                    No OpenFlow 1.3 Meter Bands active in Legacy Drop-Tail FIFO mode (all traffic shares a single 4,500 KB FIFO buffer).
                </td>
            </tr>
        `;
        return;
    }

    meters.forEach(m => {
        const tr = document.createElement("tr");
        const hasDrops = m.packets_dropped > 0;
        tr.innerHTML = `
            <td><span class="mono" style="font-weight:700;">Meter #${m.meter_id}</span></td>
            <td><strong>${m.flow_name}</strong> <span class="mono" style="color:#64748b;">(${m.flow_id})</span></td>
            <td><span class="tag-cell">OFPMBT_DROP (KBPS | BURST)</span></td>
            <td><span class="mono">${m.rate_kbps.toLocaleString()} kbps (${(m.rate_kbps / 1000).toFixed(1)} Mbps)</span></td>
            <td><span class="mono">${m.burst_size_kb.toLocaleString()} kb</span></td>
            <td><span class="mono">${(m.packets_in || 0).toLocaleString()} pkts</span></td>
            <td><span class="status-tag ${hasDrops ? 'neutral' : ''}">${(m.packets_dropped || 0).toLocaleString()} dropped</span></td>
        `;
        tbody.appendChild(tr);
    });
}

async function promptDeviceBrand(mac, ip, currentName) {
    const cleanDefault = currentName.replace(/\s*\(\.\d+\)$/, "");
    const input = window.prompt(
        `Phone ${ip} (${mac}) is using iOS/Android Randomized Private MAC, which hides its factory brand from Wi-Fi scanners.\n\nEnter its brand/name (e.g. "Apple iPhone", "Samsung Galaxy", "Xiaomi Redmi", "Vivo"):`,
        cleanDefault.includes("Randomized") ? "" : cleanDefault
    );
    if (input === null) return;
    stateVersion++;
    try {
        const res = await fetch("/api/set_device_label", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mac: mac, ip: ip, label: input.trim() })
        });
        const data = await res.json();
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error setting device label:", err);
    }
}
window.promptDeviceBrand = promptDeviceBrand;

async function onDevicePolicyChange(ip, policy) {
    stateVersion++;
    try {
        const res = await fetch("/api/set_device_policy", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip: ip, policy: policy })
        });
        const data = await res.json();
        applyStatusPayload(data);
        const box = document.getElementById("live-transfer-result-box");
        if (box) {
            const isBlock = policy === "BLOCK";
            box.innerHTML = `
                <div class="transfer-placeholder" style="color:${isBlock ? '#dc2626' : '#059669'};font-weight:600;">
                    OpenFlow 1.3 <code>OFPT_FLOW_MOD</code> & Windows QoS policy applied to <strong>${ip}</strong> &rarr; <strong>${policy}</strong>. Click <strong>Test</strong> next to the device to verify live TCP rate shaping.
                </div>
            `;
        }
    } catch (err) {
        console.error("Error setting device QoS policy:", err);
    }
}
window.onDevicePolicyChange = onDevicePolicyChange;

async function applyDeviceRateCap(ip) {
    const ipId = ip.replace(/\./g, "_");
    const inp = document.getElementById(`dev-rate-${ipId}`);
    if (!inp) return;
    const val = inp.value.trim() === "" ? 0 : parseFloat(inp.value);
    if (isNaN(val) || val < 0) return;
    inp.blur();
    stateVersion++;
    try {
        const res = await fetch("/api/set_device_rate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ip: ip, rate_mbps: val })
        });
        const data = await res.json();
        applyStatusPayload(data);
        const box = document.getElementById("live-transfer-result-box");
        if (box) {
            box.innerHTML = `
                <div class="transfer-placeholder" style="color:#059669;font-weight:600;">
                    ${val > 0
                        ? `Custom WinDivert rate cap of <strong>${val.toFixed(2)} Mbps</strong> applied live to <strong>${ip}</strong>.`
                        : `Custom rate cap cleared for <strong>${ip}</strong> (returned to Auto / LP QoS policy).`}
                </div>
            `;
        }
    } catch (err) {
        console.error("Error setting device custom rate cap:", err);
    }
}
window.applyDeviceRateCap = applyDeviceRateCap;

async function runDeviceTransferTest(ip, flowId, deviceTitle) {
    const box = document.getElementById("live-transfer-result-box");
    if (!box) return;

    box.innerHTML = `
        <div class="transfer-placeholder" style="color:#0284c7;font-weight:600;">
            Transmitting real 512 KB binary TCP socket payload for <strong>${deviceTitle} (${ip})</strong> through policy <code>${flowId}</code>...
        </div>
    `;

    try {
        stateVersion++;
        const res = await fetch("/api/live_transfer", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ flow_id: flowId, target_ip: ip, payload_kb: 512 })
        });
        const data = await res.json();
        if (data.success && data.transfer) {
            applyStatusPayload(data);
            const tr = data.transfer;
            const isBlocked = tr.flow_id === "BLOCK" || tr.bytes_transferred === 0;
            const isFast = !isBlocked && tr.wall_clock_time_ms < 250 && tr.tcp_retransmissions === 0;
            const color = isBlocked ? "#dc2626" : (isFast ? "#059669" : (tr.mode === "TRADITIONAL_FIFO" ? "#dc2626" : "#d97706"));

            box.innerHTML = `
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong style="font-size:12.5px;color:#0f172a;">${deviceTitle} (${ip}) • ${tr.payload_kb} KB TCP Payload</strong>
                    <span class="status-tag ${isFast ? '' : 'degraded'}">${tr.qos_treatment}</span>
                </div>
                <div class="transfer-result-grid">
                    <div class="transfer-stat-box">
                        <span>Wall-Clock Time</span>
                        <strong style="color:${color};">${isBlocked ? 'DROPPED' : tr.wall_clock_time_ms + ' ms'}</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>Queue Wait Delay</span>
                        <strong>${tr.queue_wait_ms} ms</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>Achieved Speed</span>
                        <strong style="color:${color};">${tr.achieved_throughput_mbps} Mbps</strong>
                    </div>
                    <div class="transfer-stat-box">
                        <span>Dropped / Retrans</span>
                        <strong style="color:${isBlocked ? '#dc2626' : '#0f172a'};">${tr.tcp_retransmissions} pkts</strong>
                    </div>
                </div>
            `;
        }
    } catch (err) {
        box.innerHTML = `<div class="transfer-placeholder" style="color:#dc2626;">Device transfer test error: ${err.message}</div>`;
    }
}
window.runDeviceTransferTest = runDeviceTransferTest;

let lpPolicyRendered = false;

function updateLpPolicyTable(policyMap) {
    const tbody = document.getElementById("lp-policy-table-body");
    if (!tbody || !policyMap) return;
    // Update slider pills & SLA labels live even while user isn't editing the table
    for (const [fid, cfg] of Object.entries(policyMap)) {
        const pill = document.getElementById(`pill-${fid}`);
        if (pill) {
            const prefix = pill.textContent.split("•")[0].trim();
            pill.textContent = `${prefix} • W: ${Number(cfg.priority_weight).toFixed(1)}`;
        }
        const sla = document.getElementById(`sla-${fid}`);
        if (sla) {
            if (cfg.category === "casual") {
                const capTxt = cfg.max_cap < 0 ? "Uncapped" : `Max ${cfg.max_cap}% Cap`;
                sla.textContent = `SLA: ${capTxt} (${fid === "f_stream" ? "Meter #4" : "Meter #5"})`;
            } else {
                const qTxt = cfg.category === "admin" ? "Queue 2" : "Queue 1";
                sla.textContent = `SLA: Min ${cfg.min_guarantee}% Floor (${qTxt})`;
            }
        }
    }
    // Don't overwrite inputs if user is currently focused inside the LP policy tab
    if (lpPolicyRendered && tbody.contains(document.activeElement)) return;
    tbody.innerHTML = "";
    const order = ["f_lms", "f_video", "f_admin", "f_stream", "f_bulk"];
    order.forEach(fid => {
        const cfg = policyMap[fid];
        if (!cfg) return;
        const tr = document.createElement("tr");
        tr.innerHTML = `
            <td><strong>${cfg.name}</strong> <span class="mono" style="color:#64748b;">(${fid})</span></td>
            <td><span class="tag-cell">${cfg.category}</span></td>
            <td><input type="number" step="0.1" min="0.1" max="10" id="lp-w-${fid}" value="${cfg.priority_weight}" class="select-input policy-num-input"></td>
            <td><input type="number" step="1" min="0" max="60" id="lp-min-${fid}" value="${cfg.min_guarantee}" class="select-input policy-num-input"></td>
            <td><input type="number" step="1" min="-1" max="100" id="lp-max-${fid}" value="${cfg.max_cap}" class="select-input policy-num-input"></td>
        `;
        tbody.appendChild(tr);
    });
    lpPolicyRendered = true;
}

async function saveLpPolicy() {
    const order = ["f_lms", "f_video", "f_admin", "f_stream", "f_bulk"];
    const policy = {};
    order.forEach(fid => {
        const wEl = document.getElementById(`lp-w-${fid}`);
        const minEl = document.getElementById(`lp-min-${fid}`);
        const maxEl = document.getElementById(`lp-max-${fid}`);
        if (wEl && minEl && maxEl) {
            policy[fid] = {
                priority_weight: parseFloat(wEl.value),
                min_guarantee: parseFloat(minEl.value),
                max_cap: parseFloat(maxEl.value),
            };
        }
    });
    stateVersion++;
    try {
        const res = await fetch("/api/set_lp_policy", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ policy })
        });
        const data = await res.json();
        lpPolicyRendered = false;
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error saving LP policy:", err);
    }
}
window.saveLpPolicy = saveLpPolicy;

async function resetLpPolicy() {
    stateVersion++;
    try {
        const res = await fetch("/api/reset_lp_policy", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
        });
        const data = await res.json();
        lpPolicyRendered = false;
        applyStatusPayload(data);
    } catch (err) {
        console.error("Error resetting LP policy:", err);
    }
}
window.resetLpPolicy = resetLpPolicy;

function updateEventsTable(events) {
    const countEl = document.getElementById("count-events");
    if (countEl) countEl.textContent = String((events || []).length);
    const tbody = document.getElementById("events-table-body");
    if (!tbody) return;
    if (!events || events.length === 0) {
        tbody.innerHTML = `<tr><td colspan="4" class="mono" style="text-align:center;color:#64748b;">No events recorded yet.</td></tr>`;
        return;
    }
    tbody.innerHTML = "";
    events.forEach(ev => {
        const tr = document.createElement("tr");
        const levelCls = ev.level === "alert" || ev.level === "warn" ? "degraded" : (ev.level === "success" ? "" : "neutral");
        tr.innerHTML = `
            <td class="mono">${ev.timestamp || ""}</td>
            <td><span class="status-tag ${levelCls}">${(ev.level || "info").toUpperCase()}</span></td>
            <td><strong>${ev.title || ""}</strong></td>
            <td>${ev.detail || ""}</td>
        `;
        tbody.appendChild(tr);
    });
}
