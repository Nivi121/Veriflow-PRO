// VeriFlow Pro Dashboard Controller — Violet & Pink Theme

const STAGE_ORDER = ["DISCOVER", "PLAN", "EXECUTE", "DIAGNOSE", "RECOMMEND", "VERIFY"];

const state = {
  activeAuditId: null,
  activeAudit: null,
  eventSource: null,
  lastEventId: 0,
  eventCount: 0,
  demoConfig: null,
  selectedFindingId: null,
  riskChart: null,
  severityChart: null,
};

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityBadgeClass(sev) {
  switch ((sev || "").toLowerCase()) {
    case "critical": return "bg-gradient-to-r from-pink-600 to-rose-600 text-white font-semibold";
    case "high": return "bg-purple-700 text-white font-semibold";
    case "medium": return "bg-fuchsia-100 text-fuchsia-800 border border-fuchsia-300";
    case "low": return "bg-violet-100 text-violet-800 border border-violet-300";
    default: return "bg-purple-50 text-purple-600 border border-purple-200";
  }
}

function methodBadgeClass(method) {
  switch ((method || "").toUpperCase()) {
    case "GET": return "bg-violet-600 text-white";
    case "POST": return "bg-pink-600 text-white";
    case "PUT":
    case "PATCH": return "bg-fuchsia-100 text-fuchsia-800 border border-fuchsia-300";
    case "DELETE": return "bg-rose-100 text-rose-800 border border-rose-300";
    default: return "bg-purple-100 text-purple-800";
  }
}

// ---------------------------------------------------------------------------
// Tab Navigation
// ---------------------------------------------------------------------------
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    document.getElementById(`tab-${tab}`).classList.remove("hidden");
    if (tab === "history") loadAuditHistory();
  });
});

// ---------------------------------------------------------------------------
// Health & Demo Config Initialization
// ---------------------------------------------------------------------------
async function initApp() {
  initCharts();
  await Promise.all([checkHealth(), loadDemoConfig(), loadAuditHistory()]);
}

async function checkHealth() {
  const pill = document.getElementById("system-health-pill");
  const llmPill = document.getElementById("sidebar-llm-pill");
  try {
    const res = await fetch("/health");
    const data = await res.json();
    const ok = data.status === "healthy";
    pill.innerHTML = `<span class="w-1.5 h-1.5 rounded-full ${ok ? "bg-pink-500" : "bg-amber-500"}"></span> ${ok ? "ONLINE" : "DEGRADED"}`;
    pill.className = `inline-flex items-center gap-1.5 font-mono font-semibold ${ok ? "text-violet-700" : "text-amber-700"}`;
    if (llmPill) {
      if (data.gemini_configured) {
        llmPill.textContent = `${data.gemini_model} (LIVE)`;
        llmPill.className = "font-mono text-[11px] font-semibold text-pink-700";
      } else {
        llmPill.textContent = "fallback (set GEMINI_API_KEY)";
        llmPill.className = "font-mono text-[11px] text-[#6B5A8E]";
      }
    }
  } catch {
    pill.textContent = "OFFLINE";
    pill.className = "inline-flex items-center gap-1.5 font-mono font-semibold text-pink-700";
    if (llmPill) llmPill.textContent = "unknown";
  }
}

async function loadDemoConfig() {
  try {
    const res = await fetch("/api/demo/config");
    const data = await res.json();
    if (data.enabled) {
      state.demoConfig = data;
      document.getElementById("btn-load-demo").classList.remove("hidden");
      if (data.patched_base_url) {
        document.getElementById("btn-load-patched-demo").classList.remove("hidden");
      }
    }
  } catch {
    // Ignore if unavailable
  }
}

document.getElementById("btn-load-demo").addEventListener("click", () => {
  if (!state.demoConfig) return;
  document.getElementById("input-target-name").value = state.demoConfig.target_name;
  document.getElementById("input-base-url").value = state.demoConfig.base_url;
  document.getElementById("input-openapi-url").value = state.demoConfig.openapi_url;
  document.getElementById("input-use-demo").value = "true";
  document.getElementById("input-auth-confirm").checked = true;
  document.getElementById("demo-banner").classList.remove("hidden");
  document.getElementById("demo-banner").textContent = state.demoConfig.warning;
});

document.getElementById("btn-load-patched-demo").addEventListener("click", () => {
  if (!state.demoConfig) return;
  document.getElementById("input-target-name").value = state.demoConfig.patched_target_name;
  document.getElementById("input-base-url").value = state.demoConfig.patched_base_url;
  document.getElementById("input-openapi-url").value = state.demoConfig.patched_openapi_url;
  document.getElementById("input-use-demo").value = "true";
  document.getElementById("input-auth-confirm").checked = true;
  document.getElementById("demo-banner").classList.remove("hidden");
  document.getElementById("demo-banner").textContent =
    "Patched Demo Target selected (/patched): verifies closed-loop remediation (expected Risk 0/100).";
});

["input-base-url", "input-openapi-url"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => {
    if (state.demoConfig) {
      const b = document.getElementById("input-base-url").value.trim().toLowerCase();
      const demoOrigin = new URL(state.demoConfig.base_url).origin.toLowerCase();
      const isLocalDemo = b.includes("127.0.0.1:8001") || b.includes("localhost:8001") || b.startsWith(demoOrigin);
      document.getElementById("input-use-demo").value = isLocalDemo ? "true" : "false";
      document.getElementById("demo-banner").classList.toggle("hidden", !isLocalDemo);
    }
  });
});

document.getElementById("input-auth-type").addEventListener("change", (e) => {
  const show = e.target.value !== "none";
  document.getElementById("auth-token-wrap").classList.toggle("hidden", !show);
});

// ---------------------------------------------------------------------------
// Start & Cancel Audit
// ---------------------------------------------------------------------------
document.getElementById("new-audit-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errBox = document.getElementById("form-error");
  errBox.classList.add("hidden");

  const authType = document.getElementById("input-auth-type").value;
  const authToken = document.getElementById("input-auth-token").value;
  let baseUrl = document.getElementById("input-base-url").value.trim();
  let openapiUrl = document.getElementById("input-openapi-url").value.trim();
  if (baseUrl && !baseUrl.includes("://")) {
    const scheme = /^(127\.0\.0\.1|localhost)/i.test(baseUrl) ? "http://" : "https://";
    baseUrl = scheme + baseUrl;
  }
  if (openapiUrl && !openapiUrl.includes("://")) {
    if (openapiUrl.startsWith("/")) {
      openapiUrl = new URL(openapiUrl, baseUrl).toString();
    } else {
      const scheme = /^(127\.0\.0\.1|localhost)/i.test(openapiUrl) ? "http://" : "https://";
      openapiUrl = scheme + openapiUrl;
    }
  }
  const payload = {
    target_name: document.getElementById("input-target-name").value.trim() || null,
    base_url: baseUrl,
    openapi_url: openapiUrl || null,
    authorization_confirmed: document.getElementById("input-auth-confirm").checked,
    use_demo_target: document.getElementById("input-use-demo").value === "true",
    auth_config: authType === "none" ? null : {
      auth_type: authType,
      header_name: document.getElementById("input-auth-header").value.trim() || "Authorization",
      token: authToken || null,
    },
  };

  const btn = document.getElementById("btn-start-audit");
  btn.disabled = true;
  try {
    const res = await fetch("/api/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Failed to start audit.");
    }
    document.getElementById("input-auth-token").value = "";
    await selectAudit(data.id, true);
    await loadAuditHistory();
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("btn-cancel-audit").addEventListener("click", async () => {
  if (!state.activeAuditId) return;
  await fetch(`/api/audits/${state.activeAuditId}/cancel`, { method: "POST" });
});

// ---------------------------------------------------------------------------
// Select Audit & Connect SSE Stream
// ---------------------------------------------------------------------------
async function selectAudit(auditId, resetLog = true) {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  state.activeAuditId = auditId;
  state.lastEventId = 0;
  state.selectedFindingId = null;

  if (resetLog) {
    state.eventCount = 0;
    document.getElementById("sse-log").innerHTML = "";
    document.getElementById("event-counter").textContent = "0 events";
  }

  await refreshAuditDetail(auditId);

  if (state.activeAudit && ["pending", "running"].includes(state.activeAudit.status)) {
    connectSSE(auditId, state.lastEventId);
  } else {
    setSSEBadge("Historical Snapshot", "bg-purple-50 text-violet-700 border border-purple-200");
  }
}

function setSSEBadge(text, cls) {
  const el = document.getElementById("sse-connection-badge");
  el.textContent = text;
  el.className = `text-[11px] font-mono px-2.5 py-0.5 rounded ${cls}`;
}

function connectSSE(auditId, sinceId = 0) {
  if (state.eventSource) state.eventSource.close();
  setSSEBadge("SSE Connected", "bg-gradient-to-r from-violet-600 to-pink-500 text-white");
  const url = `/api/audits/${encodeURIComponent(auditId)}/events?last_event_id=${sinceId}`;
  const es = new EventSource(url);
  state.eventSource = es;

  const eventTypes = [
    "audit_initialized",
    "openapi_downloaded",
    "endpoints_discovered",
    "architect_planning",
    "test_cases_generated",
    "executor_started",
    "request_completed",
    "failure_detected",
    "secret_exposure_detected",
    "diagnostician_analyzing",
    "risk_calculated",
    "patch_generated",
    "regression_suite_created",
    "audit_completed",
    "audit_failed",
    "audit_cancelled",
  ];

  eventTypes.forEach((evType) => {
    es.addEventListener(evType, async (msg) => {
      const ev = JSON.parse(msg.data);
      state.lastEventId = Math.max(state.lastEventId, ev.id || 0);
      appendSSELog(ev);
      updateStepper(ev.stage, ev.event_type);

      if (["endpoints_discovered", "test_cases_generated", "request_completed", "risk_calculated", "regression_suite_created", "audit_completed", "audit_failed", "audit_cancelled"].includes(evType)) {
        await refreshAuditDetail(auditId);
      }

      if (["audit_completed", "audit_failed", "audit_cancelled"].includes(evType)) {
        es.close();
        state.eventSource = null;
        setSSEBadge("Stream Completed", "bg-pink-50 text-pink-700 border border-pink-200");
        await loadAuditHistory();
      }
    });
  });

  es.onerror = () => {
    if (state.activeAudit && ["completed", "failed", "cancelled"].includes(state.activeAudit.status)) {
      es.close();
      return;
    }
    setSSEBadge("Reconnecting...", "bg-fuchsia-50 text-fuchsia-700 border border-fuchsia-200");
  };
}

function appendSSELog(ev) {
  const log = document.getElementById("sse-log");
  const existing = log.querySelector(`[data-ev-id="${ev.id}"]`);
  if (existing) return;

  state.eventCount += 1;
  document.getElementById("event-counter").textContent = `${state.eventCount} events`;

  let color = "text-purple-100";
  if (ev.event_type === "failure_detected" || ev.event_type === "audit_failed") color = "text-pink-300 font-semibold";
  else if (ev.event_type === "secret_exposure_detected") color = "text-rose-300 font-bold";
  else if (ev.event_type === "audit_completed") color = "text-fuchsia-200 font-semibold";

  const ts = ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : "";
  const row = document.createElement("div");
  row.dataset.evId = ev.id;
  row.className = `flex gap-2 ${color}`;
  row.innerHTML = `<span class="text-purple-400 shrink-0">[${escapeHtml(ts)}]</span><span class="text-pink-400 font-semibold shrink-0">[${escapeHtml(ev.stage)}]</span><span>${escapeHtml(ev.message)}</span>`;
  log.appendChild(row);
  log.scrollTop = log.scrollHeight;
}

// ---------------------------------------------------------------------------
// Refresh & Render Audit Detail
// ---------------------------------------------------------------------------
async function refreshAuditDetail(auditId) {
  const res = await fetch(`/api/audits/${encodeURIComponent(auditId)}`);
  if (!res.ok) return;
  const audit = await res.json();
  state.activeAudit = audit;

  document.getElementById("sidebar-audit-id").textContent = `${audit.id} (${audit.target_name})`;
  document.getElementById("sidebar-audit-status").textContent = audit.status.toUpperCase();

  const isRunning = ["pending", "running"].includes(audit.status);
  document.getElementById("btn-cancel-audit").classList.toggle("hidden", !isRunning);

  updateStepper(audit.current_stage, audit.status === "completed" ? "audit_completed" : "");
  updateAgentCards(audit);
  renderInventory(audit.inventory);
  renderScenariosAndExecution(audit.scenarios, audit.execution_results);
  renderRiskAndCharts(audit.risk_assessment);
  renderFindings(audit.findings);
  renderArtifacts(audit.artifacts);

  if (audit.events && audit.events.length > 0) {
    audit.events.forEach((ev) => {
      state.lastEventId = Math.max(state.lastEventId, ev.id);
      appendSSELog(ev);
    });
  }
}

function updateStepper(currentStage, eventType) {
  const idx = STAGE_ORDER.indexOf(currentStage);
  document.querySelectorAll("#pipeline-stepper .stage-pill").forEach((pill, i) => {
    pill.classList.remove("active", "done");
    if (eventType === "audit_completed" || (idx >= 0 && i < idx)) {
      pill.classList.add("done");
    } else if (i === idx) {
      pill.classList.add("active");
    }
  });
}

function updateAgentCards(audit) {
  const stageIdx = STAGE_ORDER.indexOf(audit.current_stage);
  const completed = audit.status === "completed";

  const setCard = (key, running, done, badgeText, descText) => {
    const card = document.getElementById(`agent-card-${key}`);
    const badge = document.getElementById(`badge-${key}`);
    const desc = document.getElementById(`desc-${key}`);
    card.classList.remove("running", "done");
    badge.classList.remove("running", "done");
    if (done) {
      card.classList.add("done");
      badge.classList.add("done");
    } else if (running) {
      card.classList.add("running");
      badge.classList.add("running");
    }
    badge.textContent = badgeText;
    if (descText) desc.textContent = descText;
  };

  setCard(
    "architect",
    audit.current_stage === "PLAN" && !completed,
    completed || stageIdx > 1,
    audit.architect_mode ? audit.architect_mode : (stageIdx === 1 ? "PLANNING" : "IDLE"),
    audit.scenarios?.length ? `Generated ${audit.scenarios.length} diverse scenarios.` : "Plans 6 diverse safe scenarios from OpenAPI spec."
  );
  setCard(
    "executor",
    audit.current_stage === "EXECUTE" && !completed,
    completed || stageIdx > 2,
    completed || stageIdx > 2 ? "DONE" : (stageIdx === 2 ? "RUNNING" : "IDLE"),
    audit.execution_results?.length ? `Executed ${audit.execution_results.length} HTTP tests (timeout=5s).` : "Async httpx runner, drift & secret scanner."
  );
  setCard(
    "diagnostician",
    audit.current_stage === "DIAGNOSE" && !completed,
    completed || stageIdx > 3,
    audit.diagnostician_mode ? audit.diagnostician_mode : (stageIdx === 3 ? "ANALYZING" : "IDLE"),
    audit.findings ? `Diagnosed ${audit.findings.length} confirmed finding(s).` : "Evidence-grounded RCA & FastAPI patches."
  );
}

function renderInventory(inventory) {
  const list = document.getElementById("inventory-list");
  const count = document.getElementById("inventory-count");
  if (!inventory || !inventory.endpoints?.length) {
    count.textContent = "0 endpoints";
    list.innerHTML = `<div class="text-xs text-[#8B7AA8]">Awaiting OpenAPI discovery...</div>`;
    return;
  }
  count.textContent = `${inventory.endpoints.length} endpoints`;
  list.innerHTML = inventory.endpoints
    .map(
      (ep) => `
    <div class="p-2.5 rounded-lg bg-purple-50/60 border border-purple-200/70 flex items-center justify-between gap-2">
      <div class="min-w-0">
        <div class="flex items-center gap-2">
          <span class="text-[10px] font-mono px-1.5 py-0.5 rounded ${methodBadgeClass(ep.method)}">${escapeHtml(ep.method)}</span>
          <span class="text-xs font-mono text-[#1E1035] truncate">${escapeHtml(ep.path)}</span>
        </div>
        <div class="text-[11px] text-[#6B5A8E] truncate mt-0.5">${escapeHtml(ep.summary || ep.description || "No summary")}</div>
      </div>
      ${ep.requires_auth ? `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-pink-50 text-pink-700 border border-pink-200 shrink-0">AUTH</span>` : ""}
    </div>`
    )
    .join("");
}

function renderScenariosAndExecution(scenarios = [], results = []) {
  const grid = document.getElementById("scenarios-grid");
  const label = document.getElementById("exec-progress-label");
  const bar = document.getElementById("exec-progress-bar");

  const total = scenarios.length || 6;
  const done = results.length;
  label.textContent = `${done} / ${total} scenarios`;
  bar.style.width = `${Math.min(100, Math.round((done / Math.max(1, total)) * 100))}%`;

  if (!scenarios.length) {
    grid.innerHTML = `<div class="text-xs text-[#8B7AA8] col-span-full">No scenarios generated yet.</div>`;
    return;
  }

  const resMap = Object.fromEntries(results.map((r) => [r.scenario_id, r]));
  grid.innerHTML = scenarios
    .map((sc) => {
      const r = resMap[sc.scenario_id];
      let statusBadge = `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-purple-50 text-purple-600 border border-purple-200">QUEUED</span>`;
      let detailLine = `<span class="text-[#8B7AA8]">${escapeHtml(sc.category)}</span>`;
      if (r) {
        statusBadge = r.passed
          ? `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-violet-100 text-violet-800 border border-violet-300">PASS · ${r.status_code}</span>`
          : `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-gradient-to-r from-pink-600 to-rose-600 text-white">FAIL · ${r.status_code || "ERR"}</span>`;
        detailLine = `<span class="text-[#6B5A8E]">${r.latency_ms.toFixed(0)}ms · ${escapeHtml(r.failure_types.join(", ") || "Contract OK")}</span>`;
      }
      return `
      <div class="p-2.5 rounded-lg bg-purple-50/50 border border-purple-200/70 space-y-1">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-medium text-[#1E1035] truncate">${escapeHtml(sc.name)}</span>
          ${statusBadge}
        </div>
        <div class="flex items-center justify-between text-[11px] font-mono">
          <span class="text-violet-700 font-medium truncate">${escapeHtml(sc.method)} ${escapeHtml(sc.path)}</span>
          ${detailLine}
        </div>
      </div>`;
    })
    .join("");
}

// ---------------------------------------------------------------------------
// Charts & Risk Visualization (Violet & Pink Palette)
// ---------------------------------------------------------------------------
function initCharts() {
  const riskCtx = document.getElementById("riskGaugeChart").getContext("2d");
  state.riskChart = new Chart(riskCtx, {
    type: "doughnut",
    data: {
      labels: ["Risk", "Remaining"],
      datasets: [{ data: [0, 100], backgroundColor: ["#8b5cf6", "#f3e8ff"], borderWidth: 0 }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      rotation: -90,
      circumference: 180,
      cutout: "78%",
      plugins: { legend: { display: false }, tooltip: { enabled: false } },
    },
  });

  const sevCtx = document.getElementById("severityChart").getContext("2d");
  state.severityChart = new Chart(sevCtx, {
    type: "bar",
    data: {
      labels: ["Critical", "High", "Medium", "Low", "Info"],
      datasets: [{
        label: "Findings",
        data: [0, 0, 0, 0, 0],
        backgroundColor: ["#db2777", "#9333ea", "#c026d3", "#a855f7", "#e9d5ff"],
        borderRadius: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        y: { beginAtZero: true, ticks: { stepSize: 1, color: "#6b5a8e" }, grid: { color: "#f3e8ff" } },
        x: { ticks: { color: "#6b5a8e", font: { size: 11 } }, grid: { display: false } },
      },
    },
  });
}

function renderRiskAndCharts(risk) {
  const valEl = document.getElementById("risk-score-value");
  const catBadge = document.getElementById("risk-category-badge");
  const expEl = document.getElementById("risk-explanation");
  const countPill = document.getElementById("findings-count-pill");
  const prioEl = document.getElementById("priority-queue");

  if (!risk) {
    valEl.textContent = "--";
    catBadge.textContent = "--";
    catBadge.className = "text-[11px] font-mono px-2 py-0.5 rounded bg-purple-50 text-violet-700 border border-purple-200";
    expEl.textContent = "Run an audit to compute an explainable risk score from confirmed evidence.";
    countPill.textContent = "0 findings";
    prioEl.innerHTML = "";
    state.riskChart.data.datasets[0].data = [0, 100];
    state.riskChart.update();
    state.severityChart.data.datasets[0].data = [0, 0, 0, 0, 0];
    state.severityChart.update();
    return;
  }

  const score = risk.overall_score;
  valEl.textContent = score.toFixed(1);
  catBadge.textContent = risk.risk_category.toUpperCase();
  catBadge.className = score >= 60
    ? "text-[11px] font-mono px-2 py-0.5 rounded bg-gradient-to-r from-violet-600 to-pink-500 text-white"
    : "text-[11px] font-mono px-2 py-0.5 rounded bg-purple-100 text-violet-800 border border-purple-300";
  expEl.textContent = risk.explanation;

  const gaugeColor = score >= 80 ? "#db2777" : score >= 60 ? "#9333ea" : score >= 35 ? "#a855f7" : "#c084fc";
  state.riskChart.data.datasets[0].data = [score, Math.max(0, 100 - score)];
  state.riskChart.data.datasets[0].backgroundColor = [gaugeColor, "#f3e8ff"];
  state.riskChart.update();

  const sc = risk.severity_counts || {};
  const counts = [sc.critical || 0, sc.high || 0, sc.medium || 0, sc.low || 0, sc.info || 0];
  const totalFindings = counts.reduce((a, b) => a + b, 0);
  countPill.textContent = `${totalFindings} finding${totalFindings === 1 ? "" : "s"}`;
  state.severityChart.data.datasets[0].data = counts;
  state.severityChart.update();

  prioEl.innerHTML = (risk.recommended_priority || [])
    .slice(0, 3)
    .map((line) => `<div class="truncate font-mono">• ${escapeHtml(line)}</div>`)
    .join("");
}

// ---------------------------------------------------------------------------
// Findings Table, RCA, Patches, cURL
// ---------------------------------------------------------------------------
function renderFindings(findings = []) {
  const tbody = document.getElementById("findings-table-body");
  const filter = document.getElementById("filter-severity").value;
  const filtered = filter === "all" ? findings : findings.filter((f) => f.severity === filter);

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 text-center text-[#8B7AA8]">No findings match the current filter.</td></tr>`;
    if (!findings.length) clearFindingDetail();
    return;
  }

  tbody.innerHTML = filtered
    .map(
      (f) => `
    <tr data-finding-id="${escapeHtml(f.finding_id)}" class="cursor-pointer hover:bg-purple-50/70 transition ${state.selectedFindingId === f.finding_id ? "bg-pink-50/70" : ""}">
      <td class="py-2.5 pr-3 font-mono font-semibold text-violet-700">${escapeHtml(f.finding_id)}</td>
      <td class="py-2.5 pr-3"><span class="text-[10px] font-mono px-2 py-0.5 rounded uppercase ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
      <td class="py-2.5 pr-3 font-mono font-semibold text-[#1E1035]">${f.finding_risk_score.toFixed(1)}</td>
      <td class="py-2.5 pr-3 font-mono text-[#5B4B7A]">${escapeHtml(f.method)} ${escapeHtml(f.endpoint)}</td>
      <td class="py-2.5 pr-3 text-[#1E1035] font-medium">${escapeHtml(f.title)}</td>
      <td class="py-2.5 font-mono text-pink-700">${Math.round(f.confidence * 100)}%</td>
    </tr>`
    )
    .join("");

  tbody.querySelectorAll("tr[data-finding-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const fid = row.dataset.findingId;
      const found = findings.find((x) => x.finding_id === fid);
      if (found) {
        selectFinding(found);
        renderFindings(findings);
      }
    });
  });

  if (!state.selectedFindingId || !findings.some((f) => f.finding_id === state.selectedFindingId)) {
    selectFinding(filtered[0]);
  }
}

document.getElementById("filter-severity").addEventListener("change", () => {
  if (state.activeAudit) renderFindings(state.activeAudit.findings || []);
});

function clearFindingDetail() {
  document.getElementById("detail-finding-badge").textContent = "None";
  document.getElementById("detail-rca-content").textContent = "No findings in this audit.";
  document.getElementById("detail-curl-box").textContent = "--";
  document.getElementById("detail-vuln-code").textContent = "--";
  document.getElementById("detail-patch-code").textContent = "--";
}

function selectFinding(f) {
  state.selectedFindingId = f.finding_id;
  document.getElementById("detail-finding-badge").textContent = `${f.finding_id.toUpperCase()} · ${f.severity.toUpperCase()} · ${f.finding_risk_score}/100`;
  document.getElementById("detail-rca-content").innerHTML = `
    <div class="p-3 rounded-lg bg-violet-50/70 border border-violet-200 space-y-1">
      <div class="text-[11px] font-mono font-semibold text-violet-700">CONFIRMED EVIDENCE</div>
      <div class="text-[#1E1035] leading-relaxed">${escapeHtml(f.confirmed_evidence)}</div>
    </div>
    <div class="p-3 rounded-lg bg-pink-50/70 border border-pink-200 space-y-1">
      <div class="text-[11px] font-mono font-semibold text-pink-700">INFERRED ROOT CAUSE</div>
      <div class="text-[#4A1230] leading-relaxed">${escapeHtml(f.inferred_root_cause)}</div>
    </div>
    <div class="text-[#5B4B7A] leading-relaxed">${escapeHtml(f.explanation)}</div>
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-[11px]">
      <div class="p-2 rounded bg-purple-50 border border-purple-200 text-violet-900">Exploit: ${f.exploitability}</div>
      <div class="p-2 rounded bg-purple-50 border border-purple-200 text-violet-900">Exposure: ${f.exposure}</div>
      <div class="p-2 rounded bg-pink-50 border border-pink-200 text-pink-900">Repro: ${f.reproducibility}</div>
      <div class="p-2 rounded bg-pink-50 border border-pink-200 text-pink-900">Impact: ${f.potential_impact}</div>
    </div>`;
  document.getElementById("detail-curl-box").textContent = f.curl_command;
  document.getElementById("detail-vuln-code").textContent = f.vulnerable_pattern;
  document.getElementById("detail-patch-code").textContent = f.suggested_patch;
}

async function copyWithFeedback(btnId, sourceId, originalLabel) {
  const txt = document.getElementById(sourceId).textContent;
  if (!txt || txt === "--") return;
  await navigator.clipboard.writeText(txt);
  const btn = document.getElementById(btnId);
  btn.textContent = "Copied!";
  setTimeout(() => { btn.textContent = originalLabel; }, 1400);
}

document.getElementById("btn-copy-curl").addEventListener("click", () => {
  copyWithFeedback("btn-copy-curl", "detail-curl-box", "Copy cURL");
});

document.getElementById("btn-copy-patch").addEventListener("click", () => {
  copyWithFeedback("btn-copy-patch", "detail-patch-code", "Copy Patch");
});

// ---------------------------------------------------------------------------
// Artifacts & Exports
// ---------------------------------------------------------------------------
function renderArtifacts(artifacts = []) {
  const box = document.getElementById("artifacts-list");
  const btnPytest = document.getElementById("btn-download-pytest");
  const btnJson = document.getElementById("btn-download-report-json");
  const btnQuickMd = document.getElementById("btn-quick-export");

  const pytestArt = artifacts.find((a) => a.artifact_type === "pytest_suite");
  const jsonArt = artifacts.find((a) => a.artifact_type === "audit_report_json");
  const mdArt = artifacts.find((a) => a.artifact_type === "audit_report_md");

  btnPytest.disabled = !pytestArt;
  btnJson.disabled = !jsonArt;
  btnQuickMd.disabled = !mdArt;

  btnPytest.onclick = () => pytestArt && triggerDownload(pytestArt);
  btnJson.onclick = () => jsonArt && triggerDownload(jsonArt);
  btnQuickMd.onclick = () => mdArt && triggerDownload(mdArt);

  if (!artifacts.length) {
    box.innerHTML = `<div class="text-xs text-[#8B7AA8] col-span-full">Complete an audit to generate downloadable artifacts.</div>`;
    return;
  }

  box.innerHTML = artifacts
    .map(
      (a) => `
    <div class="p-4 rounded-xl bg-gradient-to-br from-purple-50/70 to-pink-50/60 border border-purple-200 flex flex-col justify-between gap-3 hover:border-pink-400 transition">
      <div>
        <div class="text-xs font-mono font-semibold text-violet-800">${escapeHtml(a.filename)}</div>
        <div class="text-[11px] text-[#6B5A8E] mt-1">${escapeHtml(a.artifact_type)} · ${(a.size_bytes / 1024).toFixed(1)} KB</div>
        <div class="text-[10px] font-mono text-[#8B7AA8] truncate mt-1">sha256: ${escapeHtml(a.sha256)}</div>
      </div>
      <a href="/api/audits/${encodeURIComponent(a.audit_id)}/artifacts/${encodeURIComponent(a.artifact_id)}"
         class="text-center py-1.5 px-3 rounded-lg vp-gradient-btn text-xs font-medium">
        Download Artifact
      </a>
    </div>`
    )
    .join("");
}

function triggerDownload(artifact) {
  window.location.href = `/api/audits/${encodeURIComponent(artifact.audit_id)}/artifacts/${encodeURIComponent(artifact.artifact_id)}`;
}

// ---------------------------------------------------------------------------
// Audit History & Comparison
// ---------------------------------------------------------------------------
async function loadAuditHistory() {
  const res = await fetch("/api/audits?limit=50");
  if (!res.ok) return;
  const audits = await res.json();

  const tbody = document.getElementById("history-table-body");
  if (!audits.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="py-6 text-center text-[#8B7AA8]">No historical audits yet.</td></tr>`;
  } else {
    tbody.innerHTML = audits
      .map(
        (a) => `
      <tr class="hover:bg-purple-50/60">
        <td class="py-2.5 pr-3 font-mono font-semibold text-violet-700">${escapeHtml(a.id)}</td>
        <td class="py-2.5 pr-3 text-[#1E1035]">${escapeHtml(a.target_name)}</td>
        <td class="py-2.5 pr-3 font-mono uppercase text-pink-700">${escapeHtml(a.status)}</td>
        <td class="py-2.5 pr-3 font-mono text-[#1E1035]">${a.overall_risk_score !== null ? `${a.overall_risk_score}/100 (${escapeHtml(a.risk_category)})` : "--"}</td>
        <td class="py-2.5 pr-3 font-mono text-[#4C3970]">${a.total_findings}</td>
        <td class="py-2.5 pr-3 text-[#6B5A8E]">${new Date(a.created_at).toLocaleString()}</td>
        <td class="py-2.5">
          <button data-load-audit="${escapeHtml(a.id)}" class="px-2.5 py-1 rounded vp-gradient-btn font-mono">Inspect</button>
        </td>
      </tr>`
      )
      .join("");

    tbody.querySelectorAll("button[data-load-audit]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        await selectAudit(btn.dataset.loadAudit, true);
        document.querySelector('[data-tab="workspace"]').click();
      });
    });
  }

  const options = audits
    .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.id)} — ${escapeHtml(a.target_name)} (${a.overall_risk_score ?? "--"}/100)</option>`)
    .join("");
  document.getElementById("compare-base-select").innerHTML = options;
  document.getElementById("compare-target-select").innerHTML = options;
  if (audits.length >= 2) {
    document.getElementById("compare-base-select").value = audits[1].id;
    document.getElementById("compare-target-select").value = audits[0].id;
  }
}

document.getElementById("btn-refresh-history").addEventListener("click", loadAuditHistory);

document.getElementById("btn-run-compare").addEventListener("click", async () => {
  const baseId = document.getElementById("compare-base-select").value;
  const targetId = document.getElementById("compare-target-select").value;
  const out = document.getElementById("compare-result");
  if (!baseId || !targetId) return;

  const res = await fetch(`/api/audits/${encodeURIComponent(baseId)}/compare/${encodeURIComponent(targetId)}`);
  if (!res.ok) {
    out.textContent = "Unable to compare selected audits.";
    return;
  }
  const cmp = await res.json();
  const deltaSign = cmp.risk_score_delta > 0 ? "+" : "";
  out.innerHTML = `
    <div class="grid grid-cols-1 md:grid-cols-3 gap-3 mt-2">
      <div class="p-3 rounded-lg bg-purple-50 border border-purple-200">
        <div class="text-[#6B5A8E]">Risk Score Delta</div>
        <div class="text-lg font-mono font-bold text-violet-800">${deltaSign}${cmp.risk_score_delta}</div>
      </div>
      <div class="p-3 rounded-lg bg-violet-50 border border-violet-200">
        <div class="text-[#6B5A8E]">Resolved Findings (${cmp.resolved_finding_titles.length})</div>
        <div class="text-violet-900 font-mono mt-1">${cmp.resolved_finding_titles.map(escapeHtml).join("<br>") || "None"}</div>
      </div>
      <div class="p-3 rounded-lg bg-pink-50 border border-pink-200">
        <div class="text-[#6B5A8E]">New Regressions (${cmp.new_finding_titles.length})</div>
        <div class="text-pink-800 font-mono font-semibold mt-1">${cmp.new_finding_titles.map(escapeHtml).join("<br>") || "None"}</div>
      </div>
    </div>`;
});

initApp();
