const consentEl = document.getElementById("consent");
const demoModeEl = document.getElementById("demo-mode");
const filterInputEl = document.getElementById("filter-input");
const statusBadgeEl = document.getElementById("status-badge");
const packetCountEl = document.getElementById("packet-count");
const captureModeEl = document.getElementById("capture-mode");
const sessionTimeEl = document.getElementById("session-time");
const statusMsgEl = document.getElementById("status-msg");
const startBtn = document.getElementById("start-btn");
const stopBtn = document.getElementById("stop-btn");
const refreshBtn = document.getElementById("refresh-btn");
const exportBtn = document.getElementById("export-btn");
const clearBtn = document.getElementById("clear-btn");
const packetBodyEl = document.getElementById("packet-body");
const detailPanelEl = document.querySelector(".detail-panel");
const detailGridEl = document.getElementById("detail-grid");
const detailHexEl = document.getElementById("detail-hex");
const detailTextEl = document.getElementById("detail-text");
const closeDetailBtn = document.getElementById("close-detail-btn");

const API_BASE =
  window.location.protocol === "file:" ? "http://127.0.0.1:5003" : "";

let pollTimer = null;
let lastPacketId = 0;
let allPackets = [];
let selectedPacketId = null;

if (window.location.protocol === "file:") {
  setStatus(
    "Open the app at http://127.0.0.1:5003 (do not open the HTML file directly).",
    "error"
  );
}

consentEl.addEventListener("change", () => updateControls());
demoModeEl.addEventListener("change", updateControls);
startBtn.addEventListener("click", startCapture);
stopBtn.addEventListener("click", stopCapture);
refreshBtn.addEventListener("click", refreshAll);
exportBtn.addEventListener("click", exportPackets);
clearBtn.addEventListener("click", clearPackets);
closeDetailBtn.addEventListener("click", closeDetail);

function setStatus(text, type = "") {
  statusMsgEl.textContent = text;
  statusMsgEl.className = "status-msg" + (type ? ` ${type}` : "");
}

function formatSessionTime(isoString) {
  if (!isoString) return "—";
  return new Date(isoString).toLocaleString();
}

function formatTime(isoString) {
  if (!isoString) return "—";
  return new Date(isoString).toLocaleTimeString();
}

function formatEndpoint(ip, port) {
  if (port != null) return `${ip}:${port}`;
  return ip;
}

function protocolClass(protocol) {
  const key = (protocol || "").toLowerCase();
  if (key === "tcp") return "proto-tcp";
  if (key === "udp") return "proto-udp";
  if (key === "icmp") return "proto-icmp";
  return "proto-other";
}

function updateControls(running = false) {
  const consented = consentEl.checked;
  startBtn.disabled = running || !consented;
  stopBtn.disabled = !running;
  consentEl.disabled = running;
  demoModeEl.disabled = running;
  filterInputEl.disabled = running;
}

function applyStatus(data) {
  const running = Boolean(data.running);
  statusBadgeEl.dataset.state = running ? "capturing" : "idle";
  statusBadgeEl.textContent = running ? "Capturing" : "Idle";
  packetCountEl.textContent = String(data.packet_count ?? 0);
  captureModeEl.textContent = data.demo_mode ? "Demo" : "Live";
  sessionTimeEl.textContent = formatSessionTime(data.session_started);
  updateControls(running);

  if (data.last_error) {
    setStatus(data.last_error, "error");
  }

  if (running && !pollTimer) {
    pollTimer = setInterval(refreshLive, 1200);
  } else if (!running && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function apiFetch(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.error || "Request failed.");
  }

  return data;
}

function renderPackets() {
  if (!allPackets.length) {
    packetBodyEl.innerHTML =
      '<tr class="empty-row"><td colspan="6">No packets captured yet. Start capture to begin.</td></tr>';
    return;
  }

  packetBodyEl.innerHTML = allPackets
    .slice()
    .reverse()
    .map((pkt) => {
      const preview = pkt.payload?.text || pkt.payload?.hex || "—";
      const selected = pkt.id === selectedPacketId ? " selected" : "";
      return `
        <tr data-id="${pkt.id}" class="${selected}">
          <td>${pkt.id}</td>
          <td>${formatTime(pkt.timestamp)}</td>
          <td class="addr">${formatEndpoint(pkt.src_ip, pkt.src_port)}</td>
          <td class="addr">${formatEndpoint(pkt.dst_ip, pkt.dst_port)}</td>
          <td><span class="proto ${protocolClass(pkt.protocol)}">${pkt.protocol}</span></td>
          <td class="payload-preview" title="${escapeHtml(preview)}">${escapeHtml(preview)}</td>
        </tr>
      `;
    })
    .join("");

  packetBodyEl.querySelectorAll("tr[data-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const id = Number(row.dataset.id);
      showDetail(allPackets.find((p) => p.id === id));
    });
  });
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showDetail(packet) {
  if (!packet) return;

  selectedPacketId = packet.id;
  renderPackets();

  detailPanelEl.hidden = false;
  detailGridEl.innerHTML = `
    <div><dt>Packet ID</dt><dd>${packet.id}</dd></div>
    <div><dt>Timestamp</dt><dd>${packet.timestamp}</dd></div>
    <div><dt>Source</dt><dd>${formatEndpoint(packet.src_ip, packet.src_port)}</dd></div>
    <div><dt>Destination</dt><dd>${formatEndpoint(packet.dst_ip, packet.dst_port)}</dd></div>
    <div><dt>Protocol</dt><dd>${packet.protocol}</dd></div>
    <div><dt>Payload size</dt><dd>${packet.payload?.length ?? 0} bytes</dd></div>
  `;

  detailHexEl.textContent = packet.payload?.hex || "(empty)";
  detailTextEl.textContent = packet.payload?.text || "(empty)";
  if (packet.payload?.truncated) {
    detailHexEl.textContent += "\n\n[truncated for display]";
  }
}

function closeDetail() {
  selectedPacketId = null;
  detailPanelEl.hidden = true;
  renderPackets();
}

async function fetchStatus() {
  try {
    const data = await apiFetch("/api/status");
    applyStatus(data);
  } catch (err) {
    setStatus(err.message, "error");
  }
}

async function fetchNewPackets() {
  try {
    const data = await apiFetch(`/api/packets?since=${lastPacketId}`);
    const incoming = data.packets || [];
    if (incoming.length) {
      allPackets.push(...incoming);
      lastPacketId = Math.max(...incoming.map((p) => p.id));
      renderPackets();
    }
    await fetchStatus();
  } catch (err) {
    setStatus(err.message, "error");
  }
}

async function refreshAll() {
  try {
    const data = await apiFetch("/api/packets?since=0");
    allPackets = data.packets || [];
    lastPacketId = allPackets.length
      ? Math.max(...allPackets.map((p) => p.id))
      : 0;
    renderPackets();
    await fetchStatus();
    setStatus("Refreshed.", "success");
  } catch (err) {
    setStatus(err.message, "error");
  }
}

async function refreshLive() {
  await fetchNewPackets();
}

async function startCapture() {
  try {
    setStatus("Starting capture…");
    const body = {
      consent: consentEl.checked,
      demo_mode: demoModeEl.checked,
      filter: filterInputEl.value.trim(),
    };
    const data = await apiFetch("/api/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    applyStatus(data);
    setStatus(
      data.demo_mode
        ? "Demo capture running — simulated packets will appear."
        : "Live capture running.",
      "success"
    );
    await fetchNewPackets();
  } catch (err) {
    setStatus(err.message, "error");
    await fetchStatus();
  }
}

async function stopCapture() {
  try {
    const data = await apiFetch("/api/stop", { method: "POST" });
    applyStatus(data);
    setStatus("Capture stopped.", "success");
  } catch (err) {
    setStatus(err.message, "error");
  }
}

function exportPackets() {
  window.location.href = `${API_BASE}/api/packets/export`;
}

async function clearPackets() {
  if (!confirm("Clear all captured packets?")) return;

  try {
    await apiFetch("/api/packets", { method: "DELETE" });
    allPackets = [];
    lastPacketId = 0;
    closeDetail();
    renderPackets();
    await fetchStatus();
    setStatus("Packets cleared.", "success");
  } catch (err) {
    setStatus(err.message, "error");
  }
}

async function init() {
  try {
    const health = await apiFetch("/api/health");
    if (!health.scapy_available) {
      demoModeEl.checked = true;
      setStatus("Scapy not installed — demo mode recommended.", "error");
    }
  } catch {
    setStatus("Cannot reach backend. Start app.py first.", "error");
  }

  await refreshAll();
  updateControls(false);
}

init();
