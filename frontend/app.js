import { ICONS } from "./icons.js";

const state = {
  route: "intro", // intro | overview | start-scan | findings | threats | red-teaming | bot | connections | plugins | scan-detail
  selectedScanId: null,
  data: null,
  threats: [],
  findings: [],
  targets: [],
  plugins: [],
  botMessages: [],
  alertsExpanded: false,
  filters: {
    threatQ: "",
    threatCategory: "All",
    findingSeverity: "all",
    findingStatus: "all",
    findingSource: "all",
  },
  scanDraft: {
    repos: [],
    depth: "Normal scan",
    scan_type: "Single-scan",
    focus_threats: [],
    skill: "",
    validation_skill: "",
    scope_note: "",
  },
  pollTimer: null,
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(msg) {
  const root = document.getElementById("toast-root");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => el.remove(), 2600);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    let errMsg = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (data.detail) errMsg = data.detail;
    } catch {}
    throw new Error(errMsg);
  }
  return res.json();
}

function hydrateStaticIcons() {
  document.querySelectorAll("[data-icon]").forEach((el) => {
    const name = el.getAttribute("data-icon");
    if (ICONS[name]) el.innerHTML = ICONS[name];
  });
}

async function refreshAll() {
  const [data, threats, findings, targets, plugins, botMessages] = await Promise.all([
    api("/api/state"),
    api("/api/threats"),
    api("/api/findings"),
    api("/api/redteam/targets"),
    api("/api/plugins"),
    api("/api/bot/messages"),
  ]);
  state.data = data;
  state.threats = threats;
  state.findings = findings;
  state.targets = targets;
  state.plugins = plugins;
  state.botMessages = botMessages;
  if (state.scanDraft.repos.length === 0 && data.setup.selected_repos.length > 0) {
    state.scanDraft.repos = [...data.setup.selected_repos];
  }
  managePolling();
  renderSidebar();
  if (state.route !== "intro") {
    renderView();
  }
}

function managePolling() {
  const hasActiveScan = (state.data?.recent_scans || []).some(
    (s) => s.status !== "completed"
  );
  if (hasActiveScan && !state.pollTimer) {
    state.pollTimer = setInterval(async () => {
      try {
        const [data, findings] = await Promise.all([
          api("/api/state"),
          api("/api/findings"),
        ]);
        state.data = data;
        state.findings = findings;
        renderSidebar();
        if (["overview", "findings", "scan-detail"].includes(state.route)) {
          renderView();
        }
        const stillActive = (data.recent_scans || []).some(
          (s) => s.status !== "completed"
        );
        if (!stillActive) {
          clearInterval(state.pollTimer);
          state.pollTimer = null;
          toast("Security scan completed with verified findings.");
        }
      } catch {}
    }, 1200);
  } else if (!hasActiveScan && state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

async function navigate(route, extra = {}) {
  state.route = route;
  if (extra.scanId) state.selectedScanId = extra.scanId;
  if (route === "bot") {
    try {
      state.data = await api("/api/setup/bot-visited", { method: "POST" });
      state.botMessages = await api("/api/bot/messages");
    } catch {}
  }
  renderSidebar();
  renderView();
}

function renderSidebar() {
  const shell = document.getElementById("app");
  shell.classList.toggle("is-intro", state.route === "intro");

  document.querySelectorAll(".nav-item").forEach((btn) => {
    const r = btn.getAttribute("data-route");
    btn.classList.toggle("is-active", r === state.route);
  });

  const badge = document.getElementById("nav-findings-badge");
  const totalFindings = state.data?.counts?.findings || 0;
  if (badge) {
    if (totalFindings > 0) {
      badge.hidden = false;
      badge.textContent = totalFindings;
    } else {
      badge.hidden = true;
    }
  }

  const connBadge = document.getElementById("nav-conn-badge");
  const conns = state.data?.connections || [];
  if (connBadge) {
    if (conns.length > 0) {
      connBadge.hidden = false;
      connBadge.textContent = conns.length;
    } else {
      connBadge.hidden = true;
    }
  }

  const scansCount = document.getElementById("sidebar-scans-count");
  const scans = state.data?.recent_scans || [];
  if (scansCount) scansCount.textContent = String(scans.length);

  const scansList = document.getElementById("sidebar-scans-list");
  if (scans.length === 0) {
    scansList.innerHTML = `<div class="sidebar-empty">No scans yet</div>`;
  } else {
    scansList.innerHTML = scans
      .slice(0, 4)
      .map(
        (s) => `
      <button class="sidebar-card ${state.route === "scan-detail" && state.selectedScanId === s.id ? "is-active" : ""}" data-scan-id="${esc(s.id)}">
        <div class="sidebar-card-title">${esc(s.repos[0] || s.id)}</div>
        <div class="sidebar-card-sub">${s.status === "completed" ? `Completed · ${s.findings_count} findings` : `${s.status.replace("_", " ")} · ${s.progress}%`}</div>
      </button>`
      )
      .join("");
  }

  scansList.querySelectorAll("[data-scan-id]").forEach((el) => {
    el.onclick = () => navigate("scan-detail", { scanId: el.getAttribute("data-scan-id") });
  });
}

function renderView() {
  const root = document.getElementById("view-root");
  if (state.route === "intro") {
    root.innerHTML = renderIntro();
    bindIntro();
    return;
  }
  if (!state.data) {
    root.innerHTML = `<div class="page-container"><p class="page-subtitle">Loading supradim Security...</p></div>`;
    return;
  }

  switch (state.route) {
    case "intro":
      root.innerHTML = renderIntro();
      bindIntro();
      break;
    case "overview":
      root.innerHTML = renderOverview();
      bindOverview();
      break;
    case "start-scan":
      root.innerHTML = renderStartScan();
      bindStartScan();
      break;
    case "findings":
      root.innerHTML = renderFindings();
      bindFindings();
      break;
    case "threats":
      root.innerHTML = renderThreats();
      bindThreats();
      break;
    case "red-teaming":
      root.innerHTML = renderRedTeaming();
      bindRedTeaming();
      break;
    case "bot":
      root.innerHTML = renderBot();
      bindBot();
      break;
    case "connections":
      root.innerHTML = renderConnections();
      bindConnections();
      break;
    case "plugins":
      root.innerHTML = renderPlugins();
      bindPlugins();
      break;
    case "scan-detail":
      root.innerHTML = renderScanDetail();
      bindScanDetail();
      break;
    default:
      root.innerHTML = renderOverview();
      bindOverview();
  }
}

/* --- INTRO --- */
function renderIntro() {
  return `
    <div class="intro-wrap">
      <div class="intro-content">
        <div class="intro-brand-row">
          <div class="intro-logo-box">${ICONS.supradimMarkLg}</div>
          <div>
            <div class="intro-brand-name">supradim</div>
            <div class="intro-brand-cn">超弦维度</div>
          </div>
        </div>
        <h1 class="intro-title">Ship AI systems.<br/><span class="intro-title-accent">Verify before attackers do.</span></h1>
        <p class="intro-desc">
          Continuous code scanning, authorized live red teaming, and proof-backed finding triage — built inside one focused Security workspace.
        </p>

        <div class="intro-entry-grid">
          <button class="entry-card" id="intro-scan-btn">
            <div class="entry-card-icon">${ICONS.shieldCheck}</div>
            <div class="entry-card-title">Scan repositories</div>
            <div class="entry-card-desc">Build a threat model and surface real vulnerabilities with patch diffs.</div>
          </button>
          <button class="entry-card" id="intro-rt-btn">
            <div class="entry-card-icon">${ICONS.target}</div>
            <div class="entry-card-title">Red team a target</div>
            <div class="entry-card-desc">Verify domain ownership and test live endpoints with HTTP evidence.</div>
          </button>
          <button class="entry-card" id="intro-conn-btn">
            <div class="entry-card-icon">${ICONS.plug}</div>
            <div class="entry-card-title">Import findings</div>
            <div class="entry-card-desc">Connect Snyk, Semgrep, Burp Suite or Dependabot into one queue.</div>
          </button>
        </div>

        <div class="intro-footer-bar">
          <div class="intro-pills">
            <span class="intro-pill"><span class="intro-pill-dot"></span>Proof for every finding</span>
            <span class="intro-pill"><span class="intro-pill-dot"></span>False positives filtered</span>
            <span class="intro-pill"><span class="intro-pill-dot"></span>Autonomous Security Bot</span>
          </div>
          <button class="btn btn-lime btn-sm" id="intro-skip-btn">Enter Overview ${ICONS.arrowRight}</button>
        </div>
      </div>
    </div>
  `;
}

function bindIntro() {
  document.getElementById("intro-scan-btn").onclick = () => navigate("start-scan");
  document.getElementById("intro-rt-btn").onclick = () => navigate("red-teaming");
  document.getElementById("intro-conn-btn").onclick = () => navigate("connections");
  document.getElementById("intro-skip-btn").onclick = () => navigate("overview");
}

/* --- OVERVIEW --- */
function renderOverview() {
  const { setup, setup_steps_completed, setup_steps_total, threat_alerts, counts, recent_scans } = state.data;
  const pct = Math.round((setup_steps_completed / setup_steps_total) * 100);
  const reposDone = setup.selected_repos.length > 0;

  return `
    <div class="page-container">
      <h1 class="page-title">Security overview</h1>
      <p class="page-subtitle">From finding vulnerabilities to shipping fixes.</p>

      <div class="threat-alert-box">
        <div class="threat-alert-head">
          <div style="min-width:0">
            <div class="threat-alert-title">
              ${ICONS.alertTriangle}
              <span>${threat_alerts.length} active threat alerts</span>
            </div>
            <div class="threat-alert-preview">
              ${esc(threat_alerts[0].title)}, ${esc(threat_alerts[1].title)}...
            </div>
          </div>
          <button class="btn btn-ghost btn-sm" id="toggle-alerts-btn">
            ${state.alertsExpanded ? "Collapse" : "Expand"}
            ${ICONS.chevronDown}
          </button>
        </div>
        ${state.alertsExpanded ? `
          <div class="threat-alert-list">
            ${threat_alerts.map((a) => `
              <div class="threat-alert-item">
                <div><strong>${esc(a.title)}</strong> <span class="badge badge-${esc(a.severity)}">${esc(a.severity)}</span></div>
                <div style="color:var(--text-muted); margin-top:2px;">${esc(a.summary)} · Affected: ${esc(a.affected)}</div>
              </div>
            `).join("")}
          </div>
        ` : ""}
      </div>

      <div class="card checklist-card">
        <div class="checklist-header">
          <h2 class="checklist-title">Get started with Security</h2>
          <p class="checklist-sub">Finish these steps to run your first scan</p>
          <div class="progress-row">
            <div class="progress-track">
              <div class="progress-fill" style="width:${pct}%"></div>
            </div>
            <div class="progress-text">${setup_steps_completed} of ${setup_steps_total} steps complete</div>
          </div>
        </div>

        <div class="step-row">
          <div class="step-left">
            ${setup.git_connected ? ICONS.checkCircle : `<span class="step-circle"></span>`}
            <div>
              <div class="step-title">Connect a Git provider</div>
              <div class="step-desc">${setup.git_connected ? `Connected to ${esc(setup.git_provider)}` : "supradim needs access to your code to scan it"}</div>
            </div>
          </div>
          <div class="step-actions">
            ${setup.git_connected
              ? `<button class="btn btn-sm" id="disconnect-git-btn">Disconnect</button>`
              : `<button class="btn btn-sm" id="other-providers-btn">Other providers</button>
                 <button class="btn btn-primary btn-sm" id="connect-github-btn">${ICONS.github} Connect GitHub</button>`}
          </div>
        </div>

        <div class="step-row">
          <div class="step-left">
            ${reposDone ? ICONS.checkCircle : `<span class="step-circle"></span>`}
            <div>
              <div class="step-title">Set up repositories</div>
              <div class="step-desc">${reposDone ? `${setup.selected_repos.length} selected: ${esc(setup.selected_repos.join(", "))}` : "Select the repositories to set up for scanning."}</div>
            </div>
          </div>
          <div class="step-actions">
            <button class="btn btn-sm" id="select-repos-btn" ${setup.git_connected ? "" : "disabled"}>
              ${reposDone ? "Edit repositories" : "Select repositories"}
            </button>
          </div>
        </div>

        <div class="step-row">
          <div class="step-left">
            ${setup.bot_visited ? ICONS.checkCircle : `<span class="step-circle"></span>`}
            <div>
              <div class="step-title">Continue with a Security Bot</div>
              <div class="step-desc">Tell it what to scan and it takes over from there</div>
            </div>
          </div>
          <div class="step-actions">
            <button class="btn btn-primary btn-sm" id="open-bot-btn">Open Security Bot</button>
          </div>
        </div>
      </div>

      ${(counts.scans > 0 || counts.findings > 0 || counts.redteam_targets > 0 || counts.connections > 0) ? `
        <div class="metrics-row">
          <div class="metric-card">
            <div class="metric-label">Findings</div>
            <div class="metric-value">${counts.findings}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">Critical open</div>
            <div class="metric-value" style="color:${counts.critical_open > 0 ? "var(--red)" : "var(--text)"}">${counts.critical_open}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">Scans</div>
            <div class="metric-value">${counts.scans}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">Red team targets</div>
            <div class="metric-value">${counts.redteam_targets}</div>
          </div>
        </div>
      ` : ""}

      ${recent_scans.length > 0 ? `
        <div style="margin-top:22px;">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
            <h3 style="margin:0;font-size:14px;font-weight:600;">Recent scans</h3>
            <button class="btn btn-sm" id="new-scan-quick-btn">Start scan</button>
          </div>
          <div class="card">
            <table class="list-table">
              <thead>
                <tr>
                  <th>Repositories</th>
                  <th>Depth</th>
                  <th>Status</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                ${recent_scans.map((s) => `
                  <tr class="is-clickable" data-open-scan="${esc(s.id)}">
                    <td><strong>${esc(s.repos.join(", "))}</strong></td>
                    <td style="color:var(--text-muted)">${esc(s.depth)}</td>
                    <td>
                      <span class="badge badge-${s.status === "completed" ? "completed" : "running"}">
                        ${esc(s.status.replace("_", " "))} ${s.status === "completed" ? "" : `${s.progress}%`}
                      </span>
                    </td>
                    <td>${s.findings_count}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      ` : ""}
    </div>
  `;
}

function bindOverview() {
  document.getElementById("toggle-alerts-btn").onclick = () => {
    state.alertsExpanded = !state.alertsExpanded;
    renderView();
  };
  const connectBtn = document.getElementById("connect-github-btn");
  if (connectBtn) {
    connectBtn.onclick = async () => {
      state.data = await api("/api/setup/git", {
        method: "POST",
        body: JSON.stringify({ provider: "GitHub", connected: true }),
      });
      toast("Connected to GitHub (demo).");
      renderSidebar();
      renderView();
    };
  }
  const otherBtn = document.getElementById("other-providers-btn");
  if (otherBtn) {
    otherBtn.onclick = async () => {
      state.data = await api("/api/setup/git", {
        method: "POST",
        body: JSON.stringify({ provider: "GitLab", connected: true }),
      });
      toast("Connected to GitLab (demo).");
      renderSidebar();
      renderView();
    };
  }
  const discBtn = document.getElementById("disconnect-git-btn");
  if (discBtn) {
    discBtn.onclick = async () => {
      state.data = await api("/api/setup/git", {
        method: "POST",
        body: JSON.stringify({ provider: "", connected: false }),
      });
      state.scanDraft.repos = [];
      renderSidebar();
      renderView();
    };
  }
  document.getElementById("select-repos-btn").onclick = () => openRepoPickerModal(false);
  document.getElementById("open-bot-btn").onclick = () => navigate("bot");
  const quickScan = document.getElementById("new-scan-quick-btn");
  if (quickScan) quickScan.onclick = () => navigate("start-scan");
  document.querySelectorAll("[data-open-scan]").forEach((row) => {
    row.onclick = () => navigate("scan-detail", { scanId: row.getAttribute("data-open-scan") });
  });
}

/* --- START SCAN --- */
function renderStartScan() {
  const { repos, depth, scan_type, focus_threats, skill, validation_skill, scope_note } = state.scanDraft;
  return `
    <div class="page-container is-narrow">
      <div class="scan-icon-badge">${ICONS.shieldCheck}</div>
      <h1 class="page-title">Start your scan</h1>
      <p class="page-subtitle">Pick your repositories. After you continue, supradim builds a threat model and validates findings with proof.</p>

      <div class="form-section-title">Target repositories</div>
      <div class="card">
        <div class="form-row">
          <div>
            <div class="form-label">Repositories</div>
            <div class="form-help">
              ${repos.length === 0 ? "No repositories selected" : `${repos.length} repository(ies) selected`}
            </div>
            ${repos.length > 0 ? `<div class="repo-chips">${repos.map((r) => `<span class="chip">${esc(r)}</span>`).join("")}</div>` : ""}
          </div>
          <button class="btn btn-sm" id="scan-pick-repos-btn">Select repositories</button>
        </div>
      </div>

      <div class="form-section-title">Scan settings</div>
      <div class="card">
        <div class="form-row">
          <div>
            <div class="form-label">Scan depth</div>
            <div class="form-help">Choose how thoroughly supradim investigates your code. Higher effort takes more time.</div>
          </div>
          <div class="form-control">
            <select class="select-input" id="scan-depth-select">
              <option ${depth === "Quick scan" ? "selected" : ""}>Quick scan</option>
              <option ${depth === "Normal scan" ? "selected" : ""}>Normal scan</option>
              <option ${depth === "Deep audit" ? "selected" : ""}>Deep audit</option>
            </select>
          </div>
        </div>
        <div class="form-row">
          <div>
            <div class="form-label">Focus on threats</div>
            <div class="form-help">
              ${focus_threats.length === 0 ? "Limit supradim's search to the threats you select" : `Focused on ${focus_threats.length} threat(s)`}
            </div>
            ${focus_threats.length > 0 ? `<div class="repo-chips">${focus_threats.map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</div>` : ""}
          </div>
          <button class="btn btn-sm" id="scan-pick-threats-btn">Select threats</button>
        </div>
        <div class="form-row">
          <div>
            <div class="form-label">Scan type</div>
            <div class="form-help">Scan repositories together or separately</div>
          </div>
          <div class="form-control">
            <select class="select-input" id="scan-type-select">
              <option ${scan_type === "Single-scan" ? "selected" : ""}>Single-scan</option>
              <option ${scan_type === "Cross-repo scan" ? "selected" : ""}>Cross-repo scan</option>
              <option ${scan_type === "PR diff scan" ? "selected" : ""}>PR diff scan</option>
            </select>
          </div>
        </div>
      </div>

      <div class="form-section-title">Skills</div>
      <div class="card">
        <div class="form-row">
          <div>
            <div class="form-label">Skill <span style="font-weight:400;color:var(--text-subtle)">Optional</span></div>
            <div class="form-help">Instructions for this scan to follow.</div>
          </div>
          <select class="select-input" id="scan-skill-select">
            <option value="" ${skill === "" ? "selected" : ""}>No skill</option>
            <option value="OWASP Top 10" ${skill === "OWASP Top 10" ? "selected" : ""}>OWASP Top 10</option>
            <option value="LLM Agent Red Team" ${skill === "LLM Agent Red Team" ? "selected" : ""}>LLM Agent Red Team</option>
          </select>
        </div>
        <div class="form-row">
          <div>
            <div class="form-label">Validation skill <span style="font-weight:400;color:var(--text-subtle)">Optional</span></div>
            <div class="form-help">Turns on runtime validation against a running build. Leave empty to skip.</div>
          </div>
          <select class="select-input" id="scan-validation-select">
            <option value="" ${validation_skill === "" ? "selected" : ""}>No skill</option>
            <option value="HTTP PoC Replay" ${validation_skill === "HTTP PoC Replay" ? "selected" : ""}>HTTP PoC Replay</option>
            <option value="Prompt Injection Harness" ${validation_skill === "Prompt Injection Harness" ? "selected" : ""}>Prompt Injection Harness</option>
          </select>
        </div>
      </div>

      <div class="form-section-title">Scope</div>
      <div class="card card-padded">
        <div class="form-label" style="margin-bottom:6px;">Directory or risk focus <span style="font-weight:400;color:var(--text-subtle)">Optional</span></div>
        <input class="text-input" style="width:100%" id="scan-scope-input" placeholder="e.g. src/api/, auth middleware, or LLM tool execution..." value="${esc(scope_note)}" />
      </div>

      <div style="display:flex; justify-content:flex-end; gap:10px; margin-top:22px;">
        <button class="btn" id="scan-cancel-btn">Cancel</button>
        <button class="btn btn-primary" id="scan-start-btn" ${repos.length === 0 ? "disabled" : ""}>Start scan</button>
      </div>
    </div>
  `;
}

function bindStartScan() {
  document.getElementById("scan-pick-repos-btn").onclick = () => openRepoPickerModal(true);
  document.getElementById("scan-pick-threats-btn").onclick = () => openThreatPickerModal();
  document.getElementById("scan-depth-select").onchange = (e) => { state.scanDraft.depth = e.target.value; };
  document.getElementById("scan-type-select").onchange = (e) => { state.scanDraft.scan_type = e.target.value; };
  document.getElementById("scan-skill-select").onchange = (e) => { state.scanDraft.skill = e.target.value; };
  document.getElementById("scan-validation-select").onchange = (e) => { state.scanDraft.validation_skill = e.target.value; };
  document.getElementById("scan-scope-input").oninput = (e) => { state.scanDraft.scope_note = e.target.value; };
  document.getElementById("scan-cancel-btn").onclick = () => navigate("overview");
  document.getElementById("scan-start-btn").onclick = async () => {
    try {
      const scan = await api("/api/scans", {
        method: "POST",
        body: JSON.stringify(state.scanDraft),
      });
      state.data = await api("/api/state");
      state.selectedScanId = scan.id;
      managePolling();
      toast(`Started scan ${scan.id}`);
      navigate("scan-detail", { scanId: scan.id });
    } catch (err) {
      toast(err.message);
    }
  };
}

/* --- SCAN DETAIL --- */
function renderScanDetail() {
  const scan = (state.data?.recent_scans || []).find((s) => s.id === state.selectedScanId);
  if (!scan) {
    return `<div class="page-container"><p class="page-subtitle">Scan not found.</p><button class="btn" id="back-overview-btn">Back to Overview</button></div>`;
  }
  const scanFindings = state.findings.filter((f) => f.source_ref === scan.id);

  return `
    <div class="page-container">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;">
        <div>
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:4px;">Scan · <span class="asset-mono">${esc(scan.id)}</span></div>
          <h1 class="page-title">${esc(scan.repos.join(", "))}</h1>
          <p class="page-subtitle">${esc(scan.depth)} · ${esc(scan.scan_type)}${scan.scope_note ? ` · Scope: ${esc(scan.scope_note)}` : ""}</p>
        </div>
        <span class="badge badge-${scan.status === "completed" ? "completed" : "running"}">
          ${esc(scan.status.replace("_", " "))} ${scan.status === "completed" ? "" : `${scan.progress}%`}
        </span>
      </div>

      <div class="progress-track" style="margin:18px 0 22px;height:6px;">
        <div class="progress-fill" style="width:${scan.progress}%;background:${scan.status === "completed" ? "var(--green)" : "var(--blue)"}"></div>
      </div>

      <div class="card card-padded" style="margin-bottom:20px;">
        <div style="font-size:13.5px;font-weight:600;margin-bottom:10px;">Execution timeline</div>
        ${(scan.timeline || []).map((step) => `
          <div style="display:flex;gap:12px;padding:7px 0;border-top:1px solid var(--border);font-size:13px;">
            <span class="asset-mono" style="min-width:120px;color:var(--text-subtle)">${esc(step.stage.replace("_", " "))}</span>
            <span>${esc(step.note)}</span>
          </div>
        `).join("")}
      </div>

      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;">
        <h3 style="margin:0;font-size:14px;font-weight:600;">Findings from this scan (${scanFindings.length})</h3>
        <button class="btn btn-sm" id="view-all-findings-btn">Open all findings</button>
      </div>
      <div class="card">
        ${scanFindings.length === 0 ? `
          <div class="empty-state" style="padding:32px;">
            <div class="empty-state-title">${scan.status === "completed" ? "No findings detected" : "Scanning in progress..."}</div>
            <div class="empty-state-desc">${scan.status === "completed" ? "This scan did not report any exploitable issues." : "Findings will appear here automatically once validation finishes."}</div>
          </div>
        ` : renderFindingsTable(scanFindings)}
      </div>
    </div>
  `;
}

function bindScanDetail() {
  const back = document.getElementById("back-overview-btn");
  if (back) back.onclick = () => navigate("overview");
  const allBtn = document.getElementById("view-all-findings-btn");
  if (allBtn) allBtn.onclick = () => navigate("findings");
  bindFindingRowClicks();
}

/* --- FINDINGS --- */
function renderFindingsTable(rows) {
  return `
    <table class="list-table">
      <thead>
        <tr>
          <th>Severity</th>
          <th>Finding</th>
          <th>Source</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map((f) => `
          <tr class="is-clickable" data-finding-id="${esc(f.id)}">
            <td><span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span></td>
            <td>
              <div style="font-weight:600;">${esc(f.title)}</div>
              <div class="asset-mono" style="margin-top:2px;">${esc(f.asset)}</div>
            </td>
            <td style="color:var(--text-muted);text-transform:capitalize;">${esc(f.source.replace("_", " "))}</td>
            <td><span class="badge badge-${esc(f.status)}">${esc(f.status.replace("_", " "))}</span></td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

function renderFindings() {
  const { findingSeverity, findingStatus, findingSource } = state.filters;
  const filtered = state.findings.filter((f) => {
    if (findingSeverity !== "all" && f.severity !== findingSeverity) return false;
    if (findingStatus !== "all" && f.status !== findingStatus) return false;
    if (findingSource !== "all" && f.source !== findingSource) return false;
    return true;
  });

  return `
    <div class="page-container">
      <h1 class="page-title">Findings</h1>
      <p class="page-subtitle">Unified triage queue for code scans, Red Teaming tests, and external connections.</p>

      <div class="toolbar">
        <div class="toolbar-group">
          <select class="select-input" id="filter-severity">
            <option value="all" ${findingSeverity === "all" ? "selected" : ""}>All severities</option>
            <option value="critical" ${findingSeverity === "critical" ? "selected" : ""}>Critical</option>
            <option value="high" ${findingSeverity === "high" ? "selected" : ""}>High</option>
            <option value="medium" ${findingSeverity === "medium" ? "selected" : ""}>Medium</option>
          </select>
          <select class="select-input" id="filter-status">
            <option value="all" ${findingStatus === "all" ? "selected" : ""}>All statuses</option>
            <option value="open" ${findingStatus === "open" ? "selected" : ""}>Open</option>
            <option value="confirmed" ${findingStatus === "confirmed" ? "selected" : ""}>Confirmed</option>
            <option value="false_positive" ${findingStatus === "false_positive" ? "selected" : ""}>False positive</option>
            <option value="fixed" ${findingStatus === "fixed" ? "selected" : ""}>Fixed</option>
          </select>
          <select class="select-input" id="filter-source">
            <option value="all" ${findingSource === "all" ? "selected" : ""}>All sources</option>
            <option value="code_scan" ${findingSource === "code_scan" ? "selected" : ""}>Code scan</option>
            <option value="red_team" ${findingSource === "red_team" ? "selected" : ""}>Red team</option>
            <option value="connection" ${findingSource === "connection" ? "selected" : ""}>Connection</option>
          </select>
        </div>
        <div style="font-size:12.5px;color:var(--text-muted)">${filtered.length} finding(s)</div>
      </div>

      <div class="card">
        ${filtered.length === 0 ? `
          <div class="empty-state">
            <div class="empty-state-icon">${ICONS.findings}</div>
            <div class="empty-state-title">No findings yet</div>
            <div class="empty-state-desc">Run a code scan, test a live Red Teaming target, or connect an external scanner.</div>
            <div style="display:flex;justify-content:center;gap:8px;">
              <button class="btn btn-primary btn-sm" id="empty-scan-btn">Start scan</button>
              <button class="btn btn-sm" id="empty-conn-btn">Add connection</button>
            </div>
          </div>
        ` : renderFindingsTable(filtered)}
      </div>
    </div>
  `;
}

function bindFindings() {
  document.getElementById("filter-severity").onchange = (e) => { state.filters.findingSeverity = e.target.value; renderView(); };
  document.getElementById("filter-status").onchange = (e) => { state.filters.findingStatus = e.target.value; renderView(); };
  document.getElementById("filter-source").onchange = (e) => { state.filters.findingSource = e.target.value; renderView(); };
  const s = document.getElementById("empty-scan-btn");
  if (s) s.onclick = () => navigate("start-scan");
  const c = document.getElementById("empty-conn-btn");
  if (c) c.onclick = () => navigate("connections");
  bindFindingRowClicks();
}

function bindFindingRowClicks() {
  document.querySelectorAll("[data-finding-id]").forEach((row) => {
    row.onclick = () => {
      const f = state.findings.find((x) => x.id === row.getAttribute("data-finding-id"));
      if (f) openFindingModal(f);
    };
  });
}

/* --- THREATS --- */
function renderThreats() {
  const categories = ["All", "Injection", "Auth & Access", "Network", "AI / LLM", "Supply Chain", "Runtime CVE"];
  const q = state.filters.threatQ.toLowerCase();
  const cat = state.filters.threatCategory;
  const rows = state.threats.filter((t) => {
    if (cat !== "All" && t.category !== cat) return false;
    if (q && !t.name.toLowerCase().includes(q) && !t.description.toLowerCase().includes(q) && !t.cwe.toLowerCase().includes(q)) return false;
    return true;
  });

  return `
    <div class="page-container">
      <h1 class="page-title">Threats</h1>
      <p class="page-subtitle">Built-in threat catalog used to focus scans and shape threat models.</p>

      <div class="toolbar">
        <div class="toolbar-group">
          <input class="text-input" id="threat-search-input" placeholder="Search threats or CWE..." value="${esc(state.filters.threatQ)}" style="width:240px" />
        </div>
        <div class="toolbar-group">
          ${categories.map((c) => `
            <button class="chip chip-btn ${cat === c ? "is-selected" : ""}" data-threat-cat="${esc(c)}">${esc(c)}</button>
          `).join("")}
        </div>
      </div>

      <div class="catalog-grid">
        ${rows.map((t) => `
          <div class="catalog-card">
            <div class="catalog-head">
              <span class="catalog-title">${esc(t.name)}</span>
              <span class="badge badge-${esc(t.severity)}">${esc(t.severity)}</span>
            </div>
            <div style="font-size:12px;color:var(--text-subtle);">${esc(t.category)} · <span class="asset-mono">${esc(t.cwe)}</span></div>
            <div class="catalog-desc">${esc(t.description)}</div>
            <div>
              <button class="btn btn-sm" data-scan-threat="${esc(t.name)}">Scan for this threat</button>
            </div>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

function bindThreats() {
  document.getElementById("threat-search-input").oninput = (e) => {
    state.filters.threatQ = e.target.value;
    renderView();
  };
  document.querySelectorAll("[data-threat-cat]").forEach((btn) => {
    btn.onclick = () => {
      state.filters.threatCategory = btn.getAttribute("data-threat-cat");
      renderView();
    };
  });
  document.querySelectorAll("[data-scan-threat]").forEach((btn) => {
    btn.onclick = () => {
      const t = btn.getAttribute("data-scan-threat");
      if (!state.scanDraft.focus_threats.includes(t)) {
        state.scanDraft.focus_threats.push(t);
      }
      navigate("start-scan");
    };
  });
}

/* --- RED TEAMING --- */
function renderRedTeaming() {
  const freeAvail = state.data.setup.free_redteam_available;
  return `
    <div class="page-container">
      <h1 class="page-title">Red Teaming</h1>
      <p class="page-subtitle">supradim tests targets you own for exploitable issues and reports what it finds.</p>

      ${freeAvail ? `
        <div class="info-banner">
          <div class="info-banner-title">${ICONS.gift} One free red team test is available</div>
          <div class="info-banner-desc">The next manual test of one target is free. A target can list several domains, subdomains, wildcards, IP addresses and ranges.</div>
          <button class="btn btn-sm" id="rt-add-free-btn">Add target for free test</button>
        </div>
      ` : ""}

      <div class="bot-cta-banner">
        <div>
          <div style="font-size:13.5px;font-weight:600;">Test your live app like an attacker</div>
          <button class="bot-cta-link" id="rt-bot-link">Set up red teaming with Security Bot ${ICONS.arrowRight}</button>
        </div>
        <div class="bot-avatar-sm" style="width:36px;height:36px;border-radius:9px;">${ICONS.supradimMark}</div>
      </div>

      <div class="rt-flow-card">
        <h2 class="rt-flow-heading">How a red team test works</h2>
        <div class="rt-steps">
          <div class="rt-step">
            <div class="rt-step-icon">${ICONS.globe}</div>
            <div class="rt-step-num">1</div>
            <div class="rt-step-title">Verify ownership</div>
            <div class="rt-step-desc">Add a target and prove you own the domain with a DNS record. Nothing is tested before that.</div>
          </div>
          <div class="rt-step">
            <div class="rt-step-icon">${ICONS.target}</div>
            <div class="rt-step-num">2</div>
            <div class="rt-step-title">supradim attacks it like an outsider</div>
            <div class="rt-step-desc">Maps hosts and endpoints it can reach, then tests broken access control, injection, exposed data and more.</div>
          </div>
          <div class="rt-step">
            <div class="rt-step-icon">${ICONS.shieldCheck}</div>
            <div class="rt-step-num">3</div>
            <div class="rt-step-title">Get findings with proof</div>
            <div class="rt-step-desc">Each finding comes with the request that proves it and steps to fix it. Retest once a fix ships.</div>
          </div>
        </div>
      </div>

      <div class="card" style="margin-top:16px;">
        ${state.targets.length === 0 ? `
          <div class="empty-state">
            <div class="empty-state-icon">${ICONS.target}</div>
            <div class="empty-state-title">No targets yet</div>
            <div class="empty-state-desc">Add a target to get started.</div>
            <button class="btn btn-primary btn-sm" id="rt-add-btn">+ Add target</button>
          </div>
        ` : `
          <div style="display:flex;align-items:center;justify-content:space-between;padding:14px 18px;border-bottom:1px solid var(--border);">
            <strong style="font-size:13.5px;">Authorized targets (${state.targets.length})</strong>
            <button class="btn btn-primary btn-sm" id="rt-add-btn">+ Add target</button>
          </div>
          <table class="list-table">
            <thead>
              <tr>
                <th>Domain / Host</th>
                <th>Ownership TXT</th>
                <th>Status</th>
                <th style="text-align:right">Actions</th>
              </tr>
            </thead>
            <tbody>
              ${state.targets.map((t) => `
                <tr>
                  <td>
                    <strong>${esc(t.domain)}</strong>
                    ${t.scope_notes ? `<div style="font-size:12px;color:var(--text-muted);margin-top:2px;">${esc(t.scope_notes)}</div>` : ""}
                  </td>
                  <td class="asset-mono">${esc(t.dns_token)}</td>
                  <td><span class="badge badge-${esc(t.status)}">${esc(t.status)}</span></td>
                  <td style="text-align:right">
                    ${!t.verified
                      ? `<button class="btn btn-sm" data-verify-target="${esc(t.id)}">Verify DNS</button>`
                      : `<button class="btn btn-primary btn-sm" data-run-target="${esc(t.id)}">${t.status === "completed" ? "Retest" : "Run test"}</button>`}
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        `}
      </div>
    </div>
  `;
}

function bindRedTeaming() {
  const f = document.getElementById("rt-add-free-btn");
  if (f) f.onclick = () => openAddTargetModal();
  document.getElementById("rt-add-btn").onclick = () => openAddTargetModal();
  document.getElementById("rt-bot-link").onclick = () => navigate("bot");
  document.querySelectorAll("[data-verify-target]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.getAttribute("data-verify-target");
      await api(`/api/redteam/targets/${id}/verify`, { method: "POST" });
      toast("Domain ownership verified (simulated DNS TXT).");
      await refreshAll();
    };
  });
  document.querySelectorAll("[data-run-target]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.getAttribute("data-run-target");
      await api(`/api/redteam/targets/${id}/run`, { method: "POST" });
      toast("Red team test complete. New findings added.");
      await refreshAll();
    };
  });
}

/* --- CONNECTIONS --- */
function renderConnections() {
  const providers = [
    { name: "Snyk", desc: "Import dependency and container vulnerability findings." },
    { name: "Semgrep", desc: "Ingest SAST code findings into unified triage." },
    { name: "Burp Suite", desc: "Pull dynamic web application scan results." },
    { name: "Dependabot", desc: "Sync GitHub dependency security alerts." },
  ];
  const activeProviders = new Set((state.data.connections || []).map((c) => c.provider));

  return `
    <div class="page-container">
      <h1 class="page-title">Connections</h1>
      <p class="page-subtitle">Bring findings from other security tools into supradim for unified triage and remediation.</p>

      <div class="catalog-grid">
        ${providers.map((p) => {
          const existing = (state.data.connections || []).find((c) => c.provider === p.name);
          return `
            <div class="catalog-card">
              <div class="catalog-head">
                <span class="catalog-title">${esc(p.name)}</span>
                ${existing ? `<span class="badge badge-completed">Connected</span>` : `<span class="badge badge-open">Not connected</span>`}
              </div>
              <div class="catalog-desc">${esc(p.desc)}</div>
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <span style="font-size:12px;color:var(--text-subtle)">${existing ? `${existing.imported_count} finding(s) imported` : "Demo import ready"}</span>
                ${existing
                  ? `<button class="btn btn-sm" data-disconnect-conn="${esc(existing.id)}">Disconnect</button>`
                  : `<button class="btn btn-primary btn-sm" data-connect-provider="${esc(p.name)}">Connect</button>`}
              </div>
            </div>
          `;
        }).join("")}
      </div>
    </div>
  `;
}

function bindConnections() {
  document.querySelectorAll("[data-connect-provider]").forEach((btn) => {
    btn.onclick = async () => {
      const provider = btn.getAttribute("data-connect-provider");
      await api("/api/connections", {
        method: "POST",
        body: JSON.stringify({ provider }),
      });
      toast(`Connected ${provider} and imported findings.`);
      await refreshAll();
    };
  });
  document.querySelectorAll("[data-disconnect-conn]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.getAttribute("data-disconnect-conn");
      await api(`/api/connections/${id}`, { method: "DELETE" });
      toast("Connection removed.");
      await refreshAll();
    };
  });
}

/* --- PLUGINS --- */
function renderPlugins() {
  return `
    <div class="page-container">
      <h1 class="page-title">Security Plugins</h1>
      <p class="page-subtitle">Reusable skills and validation workflows enabled for Security sessions.</p>

      <div class="catalog-grid">
        ${state.plugins.map((p) => `
          <div class="catalog-card">
            <div class="catalog-head">
              <div>
                <div class="catalog-title">${esc(p.name)}</div>
                <div style="font-size:12px;color:var(--text-subtle);margin-top:2px;">${esc(p.category)}</div>
              </div>
              <label class="toggle">
                <input type="checkbox" data-toggle-plugin="${esc(p.id)}" ${p.enabled ? "checked" : ""} />
                <span class="toggle-slider"></span>
              </label>
            </div>
            <div class="catalog-desc">${esc(p.description)}</div>
          </div>
        `).join("")}
      </div>
    </div>
  `;
}

function bindPlugins() {
  document.querySelectorAll("[data-toggle-plugin]").forEach((input) => {
    input.onchange = async (e) => {
      const id = input.getAttribute("data-toggle-plugin");
      await api(`/api/plugins/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: e.target.checked }),
      });
      toast("Plugin setting updated.");
      await refreshAll();
    };
  });
}

/* --- SECURITY BOT --- */
function renderBot() {
  return `
    <div class="bot-view">
      <div class="bot-scroll" id="bot-scroll">
        <div class="bot-inner">
          <div class="bot-hero">
            <div class="bot-avatar-lg">${ICONS.supradimMarkLg}</div>
            <div class="bot-hero-name">Supradim Security Bot</div>
          </div>

          <div style="font-size:12px;color:var(--text-subtle);margin:0 0 8px 38px;">Security Bot</div>

          ${state.botMessages.map((m, idx) => {
            const isUser = m.role === "user";
            const showAvatar = !isUser && (idx === state.botMessages.length - 1 || state.botMessages[idx + 1]?.role === "user");
            return `
              <div class="chat-row ${isUser ? "is-user" : ""}">
                ${!isUser ? `<div style="width:28px;min-width:28px;">${showAvatar ? `<div class="bot-avatar-sm">${ICONS.supradimMark}</div>` : ""}</div>` : ""}
                <div class="chat-bubble ${isUser ? "is-user" : "is-bot"}">${esc(m.content)}</div>
              </div>
            `;
          }).join("")}

          <div class="chat-quick-prompts">
            <button class="chip chip-btn" data-bot-prompt="What's my current status?">Check status</button>
            <button class="chip chip-btn" data-bot-prompt="Set up red teaming">Set up red teaming</button>
            <button class="chip chip-btn" data-bot-prompt="How do I start a scan?">Start a scan</button>
            <button class="chip chip-btn" data-bot-prompt="Summarize findings">Summarize findings</button>
          </div>
        </div>
      </div>

      <div class="bot-composer-wrap">
        <div class="bot-composer">
          <textarea id="bot-input" placeholder="Guide Security Bot while it works, or press Enter to send"></textarea>
          <div class="bot-composer-footer">
            <span class="composer-meta">Workspace-aware demo bot · Normal</span>
            <button class="send-btn" id="bot-send-btn" title="Send">${ICONS.send}</button>
          </div>
        </div>
      </div>
    </div>
  `;
}

function bindBot() {
  const scroll = document.getElementById("bot-scroll");
  scroll.scrollTop = scroll.scrollHeight;

  const sendMsg = async (text) => {
    const trimmed = text.trim();
    if (!trimmed) return;
    const res = await api("/api/bot/messages", {
      method: "POST",
      body: JSON.stringify({ message: trimmed }),
    });
    state.botMessages = res.messages;
    state.data = res.state;
    renderSidebar();
    renderView();
  };

  document.getElementById("bot-send-btn").onclick = () => {
    const input = document.getElementById("bot-input");
    sendMsg(input.value);
  };
  document.getElementById("bot-input").onkeydown = (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      sendMsg(e.target.value);
    }
  };
  document.querySelectorAll("[data-bot-prompt]").forEach((btn) => {
    btn.onclick = () => sendMsg(btn.getAttribute("data-bot-prompt"));
  });
}

/* --- MODALS --- */
function showModal(html) {
  const root = document.getElementById("modal-root");
  root.hidden = false;
  root.innerHTML = html;
  root.onclick = (e) => {
    if (e.target === root) closeModal();
  };
  root.querySelectorAll("[data-close-modal]").forEach((b) => {
    b.onclick = closeModal;
  });
}

function closeModal() {
  const root = document.getElementById("modal-root");
  root.hidden = true;
  root.innerHTML = "";
}

function openRepoPickerModal(forScanDraft) {
  const available = state.data.available_repos || [];
  const current = new Set(forScanDraft ? state.scanDraft.repos : state.data.setup.selected_repos);
  showModal(`
    <div class="modal-card">
      <div class="modal-head">
        <h3 class="modal-title">Select repositories</h3>
        <button class="icon-btn" data-close-modal>${ICONS.close}</button>
      </div>
      <div class="modal-body">
        ${available.map((r) => `
          <label class="repo-option">
            <div class="repo-option-left">
              <input type="checkbox" value="${esc(r.id)}" ${current.has(r.id) ? "checked" : ""} />
              <div>
                <div style="font-weight:600;font-size:13.5px;">${esc(r.name)}</div>
                <div style="font-size:12px;color:var(--text-muted);">${esc(r.description)}</div>
              </div>
            </div>
            <span class="chip">${esc(r.language)}</span>
          </label>
        `).join("")}
      </div>
      <div class="modal-foot">
        <button class="btn btn-sm" data-close-modal>Cancel</button>
        <button class="btn btn-primary btn-sm" id="save-repos-btn">Save selection</button>
      </div>
    </div>
  `);
  document.getElementById("save-repos-btn").onclick = async () => {
    const selected = Array.from(document.querySelectorAll("#modal-root input[type=checkbox]:checked")).map((i) => i.value);
    state.scanDraft.repos = selected;
    state.data = await api("/api/setup/repos", {
      method: "POST",
      body: JSON.stringify({ repos: selected }),
    });
    closeModal();
    toast(`Selected ${selected.length} repository(ies).`);
    renderSidebar();
    renderView();
  };
}

function openThreatPickerModal() {
  const current = new Set(state.scanDraft.focus_threats);
  showModal(`
    <div class="modal-card">
      <div class="modal-head">
        <h3 class="modal-title">Focus on threats</h3>
        <button class="icon-btn" data-close-modal>${ICONS.close}</button>
      </div>
      <div class="modal-body">
        ${state.threats.map((t) => `
          <label class="repo-option">
            <div class="repo-option-left">
              <input type="checkbox" value="${esc(t.name)}" ${current.has(t.name) ? "checked" : ""} />
              <div>
                <div style="font-weight:600;font-size:13px;">${esc(t.name)}</div>
                <div style="font-size:12px;color:var(--text-muted);">${esc(t.category)} · ${esc(t.cwe)}</div>
              </div>
            </div>
            <span class="badge badge-${esc(t.severity)}">${esc(t.severity)}</span>
          </label>
        `).join("")}
      </div>
      <div class="modal-foot">
        <button class="btn btn-sm" data-close-modal>Cancel</button>
        <button class="btn btn-primary btn-sm" id="save-threats-btn">Apply focus</button>
      </div>
    </div>
  `);
  document.getElementById("save-threats-btn").onclick = () => {
    state.scanDraft.focus_threats = Array.from(document.querySelectorAll("#modal-root input[type=checkbox]:checked")).map((i) => i.value);
    closeModal();
    renderView();
  };
}

function openAddTargetModal() {
  showModal(`
    <div class="modal-card">
      <div class="modal-head">
        <h3 class="modal-title">Add red team target</h3>
        <button class="icon-btn" data-close-modal>${ICONS.close}</button>
      </div>
      <div class="modal-body">
        <div style="margin-bottom:14px;">
          <label class="form-label" style="display:block;margin-bottom:6px;">Domain or hostname</label>
          <input class="text-input" id="rt-domain-input" style="width:100%" placeholder="e.g. app.example.com" />
        </div>
        <div>
          <label class="form-label" style="display:block;margin-bottom:6px;">Scope notes (optional)</label>
          <textarea class="textarea-input" id="rt-scope-input" style="width:100%;min-height:72px;" placeholder="Authorized endpoints, test window, excluded paths..."></textarea>
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn btn-sm" data-close-modal>Cancel</button>
        <button class="btn btn-primary btn-sm" id="create-target-btn">Add target</button>
      </div>
    </div>
  `);
  document.getElementById("create-target-btn").onclick = async () => {
    const domain = document.getElementById("rt-domain-input").value.trim();
    const scope_notes = document.getElementById("rt-scope-input").value.trim();
    if (!domain) {
      toast("Please enter a domain.");
      return;
    }
    await api("/api/redteam/targets", {
      method: "POST",
      body: JSON.stringify({ domain, scope_notes }),
    });
    closeModal();
    toast(`Added target ${domain}. Verify DNS to start testing.`);
    await refreshAll();
  };
}

function openFindingModal(f) {
  showModal(`
    <div class="modal-card is-wide">
      <div class="modal-head">
        <div style="display:flex;align-items:center;gap:8px;">
          <span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span>
          <span class="badge badge-${esc(f.status)}">${esc(f.status.replace("_", " "))}</span>
          <span class="asset-mono">${esc(f.id)}</span>
        </div>
        <button class="icon-btn" data-close-modal>${ICONS.close}</button>
      </div>
      <div class="modal-body">
        <h3 style="margin:0 0 6px;font-size:16px;">${esc(f.title)}</h3>
        <div class="asset-mono" style="margin-bottom:14px;">${esc(f.asset)} · ${esc(f.cwe)}</div>

        <div class="form-label">Summary</div>
        <p style="font-size:13px;color:var(--text-muted);line-height:1.5;margin:4px 0 14px;">${esc(f.summary)}</p>

        <div class="form-label">Proof / Evidence</div>
        <pre class="code-block">${esc(f.evidence)}</pre>

        <div class="form-label">Proposed Fix</div>
        <pre class="code-block">${esc(f.proposed_fix)}</pre>

        <div class="form-label" style="margin-bottom:6px;">Dismissal reason (optional, used for false positives)</div>
        <input class="text-input" id="dismiss-reason-input" style="width:100%" value="${esc(f.dismiss_reason || "")}" placeholder="e.g. Internal mock route, mitigated by WAF..." />
      </div>
      <div class="modal-foot" style="justify-content:space-between;">
        <button class="btn btn-sm" id="triage-fp-btn">Dismiss false positive</button>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-sm" id="triage-confirm-btn">Confirm</button>
          <button class="btn btn-primary btn-sm" id="triage-fix-btn">Mark fixed</button>
        </div>
      </div>
    </div>
  `);

  const update = async (status) => {
    const dismiss_reason = document.getElementById("dismiss-reason-input").value.trim();
    await api(`/api/findings/${f.id}`, {
      method: "PATCH",
      body: JSON.stringify({ status, dismiss_reason }),
    });
    closeModal();
    toast(`Updated finding to ${status.replace("_", " ")}.`);
    await refreshAll();
  };
  document.getElementById("triage-fp-btn").onclick = () => update("false_positive");
  document.getElementById("triage-confirm-btn").onclick = () => update("confirmed");
  document.getElementById("triage-fix-btn").onclick = () => update("fixed");
}

/* --- INIT --- */
function bindGlobalNav() {
  document.querySelectorAll("[data-route]").forEach((el) => {
    el.addEventListener("click", () => {
      navigate(el.getAttribute("data-route"));
    });
  });
  const resetHandler = async () => {
    await api("/api/setup/reset", { method: "POST" });
    state.scanDraft.repos = [];
    state.scanDraft.focus_threats = [];
    toast("Demo state reset to initial onboarding.");
    await refreshAll();
  };
  const topReset = document.getElementById("reset-demo-btn");
  if (topReset) topReset.onclick = resetHandler;
  const sideReset = document.getElementById("sidebar-reset-btn");
  if (sideReset) sideReset.onclick = resetHandler;
}

hydrateStaticIcons();
bindGlobalNav();
renderSidebar();
renderView();
refreshAll();
