(() => {
  "use strict";

  const state = {
    view: "scan",
    mode: "auto", // auto | email | phone
    detectedType: null,
    modules: [],
    selectedModuleIds: new Set(),
    activeScan: null,
    eventSource: null,
    maskReportTarget: false,
    maskHistoryTargets: false,
    settings: null,
    liveModuleStatuses: new Map(),
    confirmClearHistory: false,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(val) {
    return String(val ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function safeUrl(url) {
    if (!url || typeof url !== "string") return null;
    const trimmed = url.trim();
    if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
      return trimmed;
    }
    return null;
  }

  function toast(message, kind = "info") {
    const stack = $("#toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  function statusBadgeClass(status) {
    const map = {
      found: "badge-orange",
      not_found: "badge-emerald",
      info: "badge-indigo",
      rate_limited: "badge-amber",
      needs_api_key: "badge-muted",
      error: "badge-rose",
      skipped: "badge-muted",
      running: "badge-cyan",
      completed: "badge-emerald",
      cancelled: "badge-amber",
      failed: "badge-rose",
    };
    return map[status] || "badge-muted";
  }

  function sevBadgeClass(sev) {
    const map = {
      critical: "badge-rose",
      high: "badge-orange",
      medium: "badge-amber",
      low: "badge-emerald",
      info: "badge-indigo",
    };
    return map[sev] || "badge-muted";
  }

  function riskColor(risk) {
    const map = {
      Critical: "var(--rose)",
      High: "var(--orange)",
      Moderate: "var(--amber)",
      Low: "var(--emerald)",
      Minimal: "var(--cyan)",
    };
    return map[risk] || "var(--cyan)";
  }

  function tierBadge(tier, configured) {
    if (tier === "offline") return '<span class="badge badge-emerald">Offline</span>';
    if (tier === "free_keyless") return '<span class="badge badge-cyan">No Key</span>';
    return configured
      ? '<span class="badge badge-indigo">Free Key ✓</span>'
      : '<span class="badge badge-muted">Free Key</span>';
  }

  /* Navigation & Theme */
  const VIEW_META = {
    scan: ["New Investigation", "Enter an email address or phone number to run free, live OSINT reconnaissance."],
    results: ["Intelligence Report", "Live collector stream, identity graph, exposure score breakdown, and pivot links."],
    audit: ["Browser Domain Audit", "Compare your saved-login domains against public breaches (passwords discarded immediately)."],
    erasure: ["DPDP / GDPR Erasure Studio", "Generate legally cited data-erasure drafts and track 30-day responses locally."],
    history: ["Scan History", "Search, re-open, export, or delete locally persisted SQLite assessments."],
    settings: ["Settings & Free Keys", "Optional free-tier keys and runtime rate limits. Zero paid APIs required."],
    about: ["About & Ethics", "OSINT methodology, honesty guarantees, and authorized-use notice."],
  };

  function switchView(viewName) {
    state.view = viewName;
    $$(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`#view-${viewName}`);
    if (target) target.classList.add("active");
    $$(".chap-btn, .nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
    const [title, sub] = VIEW_META[viewName] || ["TraceLens", ""];
    $("#page-title").textContent = title;
    $("#page-subtitle").textContent = sub;
    const chapNoMap = { scan: "01", results: "02", audit: "03", erasure: "04", history: "05", settings: "06", about: "07" };
    if ($("#chapter-no")) $("#chapter-no").textContent = chapNoMap[viewName] || "01";
    if (window.TraceLensMotion && target) window.TraceLensMotion.revealStagger(target);

    if (viewName === "erasure") {
      loadErasureRequests();
      loadErasureDirectory();
    }
    if (viewName === "history") loadHistory();
    if (viewName === "settings") {
      loadSettings();
      loadCliTools();
    }
  }

  function initTheme() {
    const saved = localStorage.getItem("tracelens_theme") || "dark";
    applyTheme(saved);
    $("#theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(next);
      localStorage.setItem("tracelens_theme", next);
    });
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $("#theme-label").textContent = theme === "dark" ? "Light" : "Dark";
    const icon = $("#theme-icon");
    if (icon) {
      icon.innerHTML =
        theme === "dark"
          ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
          : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
    }
  }

  /* API helpers */
  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (!resp.ok) {
      let detail = `Request failed (${resp.status})`;
      try {
        const body = await resp.json();
        detail = body.detail || body.error || detail;
      } catch {
        // ignore
      }
      throw new Error(detail);
    }
    return resp.json();
  }

  /* Init & Health */
  async function loadHealth() {
    try {
      const h = await apiJson("/api/health");
      $("#health-badge").textContent = `${h.email_modules} Email · ${h.phone_modules} Phone · Free`;
    } catch {
      $("#health-badge").textContent = "Backend Offline";
      $("#health-badge").className = "badge badge-rose";
    }
  }

  async function loadModules() {
    try {
      const data = await apiJson("/api/modules");
      state.modules = data.modules || [];
      if (state.selectedModuleIds.size === 0) {
        state.modules.forEach((m) => {
          if (m.default_enabled) state.selectedModuleIds.add(m.id);
        });
      }
      renderModuleGrid();
    } catch (err) {
      $("#module-grid").innerHTML = `<div class="empty-inline">Failed to load modules: ${esc(err.message)}</div>`;
    }
  }

  function currentFilterType() {
    if (state.mode === "email" || state.mode === "phone") return state.mode;
    return state.detectedType;
  }

  function renderModuleGrid() {
    const filterType = currentFilterType();
    const list = filterType
      ? state.modules.filter((m) => m.target_types.includes(filterType))
      : state.modules;

    const desc = $("#module-panel-desc");
    if (filterType === "email") {
      desc.textContent = `Showing ${list.length} free email collector module(s).`;
    } else if (filterType === "phone") {
      desc.textContent = `Showing ${list.length} free phone collector module(s).`;
    } else {
      desc.textContent = `Showing all ${list.length} free collectors. Type an email or phone number above to filter automatically.`;
    }

    const grid = $("#module-grid");
    grid.innerHTML = list
      .map((m) => {
        const checked = state.selectedModuleIds.has(m.id);
        return `
          <label class="mod-card ${checked ? "selected" : ""}" data-mod-card="${esc(m.id)}">
            <input type="checkbox" data-mod-id="${esc(m.id)}" ${checked ? "checked" : ""} />
            <div class="mod-body">
              <div class="mod-top">
                <span class="mod-name">${esc(m.name)}</span>
                ${tierBadge(m.auth_tier, m.configured)}
              </div>
              <div class="mod-desc">${esc(m.description)}</div>
              ${m.caution_note ? `<div class="mod-note">Note: ${esc(m.caution_note)}</div>` : ""}
            </div>
          </label>
        `;
      })
      .join("");

    grid.querySelectorAll("input[data-mod-id]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const id = cb.dataset.modId;
        if (cb.checked) state.selectedModuleIds.add(id);
        else state.selectedModuleIds.delete(id);
        cb.closest(".mod-card").classList.toggle("selected", cb.checked);
      });
    });
  }

  /* Detection preview */
  let detectTimer = null;
  function scheduleDetect() {
    clearTimeout(detectTimer);
    detectTimer = setTimeout(runDetect, 180);
  }

  async function runDetect() {
    const val = $("#target-input").value.trim();
    const chip = $("#detect-chip");
    const hint = $("#detect-hint");
    const regionSel = $("#phone-region");

    if (!val) {
      chip.classList.add("hidden");
      hint.className = "detect-hint";
      hint.textContent = "Detects email vs. phone automatically. Normalized locally before any lookup runs.";
      if (state.mode !== "phone") regionSel.classList.add("hidden");
      state.detectedType = null;
      renderModuleGrid();
      return;
    }

    try {
      const res = await apiJson("/api/detect", {
        method: "POST",
        body: JSON.stringify({ value: val, phone_region: regionSel.value }),
      });
      state.detectedType = state.mode === "auto" ? res.detected : state.mode;
      const showRegion = state.mode === "phone" || res.detected === "phone";
      regionSel.classList.toggle("hidden", !showRegion);

      if (res.detected) {
        chip.classList.remove("hidden");
        chip.textContent = res.valid ? res.detected.toUpperCase() : "INVALID";
        chip.className = `detect-chip ${res.valid ? res.detected : "invalid"}`;
      } else {
        chip.classList.add("hidden");
      }

      if (res.valid) {
        hint.className = "detect-hint ok";
        const extra = res.details?.provider || res.details?.region_code || "";
        hint.textContent = `Normalized: ${res.normalized}${extra ? ` · ${extra}` : ""}`;
      } else {
        hint.className = "detect-hint error";
        hint.textContent = res.hint || "Enter a valid email or phone number.";
      }
      renderModuleGrid();
    } catch {
      // ignore transient errors
    }
  }

  /* Scan execution & SSE */
  function closeStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  async function submitScan(ev) {
    ev.preventDefault();
    const target = $("#target-input").value.trim();
    if (!target) return;

    if (!$("#consent-checkbox").checked) {
      toast("Please confirm authorization before launching a scan.", "error");
      return;
    }

    const explicitType = state.mode === "auto" ? null : state.mode;
    const filterType = currentFilterType();
    const enabled = state.modules
      .filter((m) => (!filterType || m.target_types.includes(filterType)) && state.selectedModuleIds.has(m.id))
      .map((m) => m.id);

    if (enabled.length === 0) {
      toast("Select at least one collector module.", "error");
      return;
    }

    const btn = $("#start-scan-btn");
    btn.disabled = true;
    try {
      const scan = await apiJson("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          target,
          target_type: explicitType,
          phone_region: $("#phone-region").value,
          enabled_modules: enabled,
          authorized_confirmed: true,
          use_cache: $("#cache-checkbox").checked,
        }),
      });
      openLiveScan(scan);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  function openLiveScan(initialScan) {
    closeStream();
    state.activeScan = initialScan;
    state.liveModuleStatuses = new Map();
    $("#nav-results").disabled = false;
    $("#active-scan-dot").classList.remove("hidden");
    switchView("results");
    renderReport(initialScan);
    updateProgressUI(initialScan.modules_completed, initialScan.modules_total, true);

    if (window.TraceLensMotion) {
      window.TraceLensMotion.setScanPulse(true);
      window.TraceLensMotion.triggerPulse();
    }
    const recDot = $("#rec-dot");
    const recLbl = $("#rec-label");
    if (recDot) recDot.classList.add("is-live");
    if (recLbl) recLbl.textContent = "SCAN";
    if ($("#hud-status-text")) $("#hud-status-text").textContent = `SCANNING ${initialScan.target_masked}`;

    const es = new EventSource(`/api/scans/${encodeURIComponent(initialScan.id)}/stream`);
    state.eventSource = es;

    es.addEventListener("scan_started", (e) => {
      const data = JSON.parse(e.data);
      (data.modules || []).forEach((m) => {
        state.liveModuleStatuses.set(m.id, { name: m.name, status: "pending" });
      });
      renderLiveChips();
    });

    es.addEventListener("module_started", (e) => {
      const data = JSON.parse(e.data);
      state.liveModuleStatuses.set(data.module_id, { name: data.module_name, status: "running" });
      renderLiveChips();
    });

    es.addEventListener("module_completed", (e) => {
      const { result } = JSON.parse(e.data);
      state.liveModuleStatuses.set(result.module_id, { name: result.module_name, status: result.status });
      renderLiveChips();

      const completed = Array.from(state.liveModuleStatuses.values()).filter(
        (x) => x.status !== "pending" && x.status !== "running"
      ).length;
      const total = state.liveModuleStatuses.size || initialScan.modules_total;
      updateProgressUI(completed, total, true);
    });

    es.addEventListener("scan_completed", (e) => {
      const { scan } = JSON.parse(e.data);
      closeStream();
      state.activeScan = scan;
      $("#active-scan-dot").classList.add("hidden");
      updateProgressUI(scan.modules_completed, scan.modules_total, false);
      renderReport(scan);
      if (window.TraceLensMotion) window.TraceLensMotion.setScanPulse(false);
      if ($("#rec-dot")) $("#rec-dot").classList.remove("is-live");
      if ($("#rec-label")) $("#rec-label").textContent = "IDLE";
      if ($("#hud-status-text")) $("#hud-status-text").textContent = `REPORT READY · EXPOSURE ${scan.exposure_score}/100`;
      toast(`Scan completed — Exposure ${scan.exposure_score}/100 (${scan.risk_level})`, "success");
    });

    es.addEventListener("scan_failed", (e) => {
      const data = JSON.parse(e.data);
      closeStream();
      $("#active-scan-dot").classList.add("hidden");
      $("#progress-banner").classList.add("hidden");
      toast(`Scan failed: ${data.error || "Unknown error"}`, "error");
    });

    es.onerror = () => {
      // EventSource may reconnect briefly; check scan state via REST if closed
      if (es.readyState === EventSource.CLOSED && state.activeScan) {
        apiJson(`/api/scans/${encodeURIComponent(state.activeScan.id)}`)
          .then((s) => {
            if (s.status !== "running") {
              state.activeScan = s;
              updateProgressUI(s.modules_completed, s.modules_total, false);
              renderReport(s);
            }
          })
          .catch(() => {});
      }
    };
  }

  function updateProgressUI(done, total, show) {
    const banner = $("#progress-banner");
    banner.classList.toggle("hidden", !show);
    if (!show) return;
    const pct = total > 0 ? Math.round((done / total) * 100) : 0;
    $("#progress-count").textContent = `${done} / ${total}`;
    $("#progress-fill").style.width = `${pct}%`;
    $("#progress-label").textContent = done >= total ? "Correlating & scoring findings…" : "Running free OSINT collectors…";
  }

  function renderLiveChips() {
    const wrap = $("#live-chips");
    wrap.innerHTML = Array.from(state.liveModuleStatuses.entries())
      .map(
        ([, info]) =>
          `<span class="live-chip ${esc(info.status)}">${esc(info.name)}: ${esc(info.status.replace("_", " ").toUpperCase())}</span>`
      )
      .join("");
  }

  /* Report Rendering */
  function renderReport(scan) {
    if (!scan) return;
    const isRunning = scan.status === "running";
    $("#report-type-badge").textContent = scan.target_type.toUpperCase();
    $("#report-status-badge").textContent = scan.status.toUpperCase();
    $("#report-status-badge").className = `badge mono ${statusBadgeClass(scan.status)}`;
    $("#report-timestamp").textContent = formatDate(scan.completed_at || scan.created_at);
    $("#report-target-text").textContent = state.maskReportTarget ? scan.target_masked : scan.target_normalized;
    $("#toggle-mask-btn").textContent = state.maskReportTarget ? "Reveal" : "Mask";
    $("#report-sub-meta").textContent = `Scan ID: ${scan.id.slice(0, 8)} · Duration: ${scan.duration_ms} ms · ${scan.modules_completed}/${scan.modules_total} modules`;

    // Gauge
    const circumference = 2 * Math.PI * 64;
    const offset = circumference * (1 - Math.max(0, Math.min(100, scan.exposure_score)) / 100);
    const arc = $("#gauge-arc");
    const col = riskColor(scan.risk_level);
    arc.style.strokeDashoffset = String(offset);
    arc.style.stroke = col;
    if (window.TraceLensMotion && !isRunning) {
      window.TraceLensMotion.animateNumber($("#gauge-score"), scan.exposure_score);
      window.TraceLensMotion.animateNumber($("#kpi-breaches"), scan.breach_count);
      window.TraceLensMotion.animateNumber($("#kpi-stealers"), scan.infostealer_count);
      window.TraceLensMotion.animateNumber($("#kpi-accounts"), scan.account_count);
    } else {
      $("#gauge-score").textContent = String(scan.exposure_score);
      $("#kpi-breaches").textContent = String(scan.breach_count);
      $("#kpi-stealers").textContent = String(scan.infostealer_count);
      $("#kpi-accounts").textContent = String(scan.account_count);
    }
    $("#gauge-score").style.color = col;
    $("#gauge-risk").textContent = scan.risk_level;
    $("#gauge-risk").style.color = col;

    $("#kpi-modules").textContent = `${scan.modules_completed}/${scan.modules_total}`;
    $("#kpi-duration").textContent = isRunning ? "Live streaming…" : `${scan.duration_ms} ms`;

    // Categorize findings
    const findings = scan.findings || [];
    const breaches = findings.filter(
      (f) => (f.category === "breach" || f.category === "infostealer") && f.status === "found"
    );
    const accounts = findings.filter(
      (f) => ["account", "profile", "identity"].includes(f.category) && f.status === "found"
    );
    const infra = findings.filter((f) =>
      ["domain", "telecom", "reputation", "coverage"].includes(f.category)
    );
    const dorks = findings.filter((f) => f.category === "dork");
    const rems = scan.remediations || [];
    const graph = scan.identity_graph || { nodes: [], edges: [], usernames: [], display_names: [], services: [], recovery_hints: [] };

    $("#tc-graph").textContent = String((graph.nodes || []).length);
    $("#tc-breaches").textContent = String(breaches.length);
    $("#tc-accounts").textContent = String(accounts.length);
    $("#tc-infra").textContent = String(infra.length);
    $("#tc-dorks").textContent = String(dorks.length);
    $("#tc-remediation").textContent = String(rems.length);

    renderOverviewTab(scan, isRunning);
    renderGraphTab(graph, scan);
    renderBreachesTab(breaches, scan);
    renderAccountsTab(accounts, scan);
    renderInfraTab(infra, scan);
    renderDorksTab(dorks);
    renderRemediationTab(rems);
  }

  function renderKv(obj) {
    const entries = Object.entries(obj || {}).filter(
      ([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0)
    );
    if (!entries.length) return "";
    return `<div class="kv-grid">${entries
      .slice(0, 12)
      .map(([k, v]) => {
        const display = Array.isArray(v)
          ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ")
          : typeof v === "object"
          ? JSON.stringify(v)
          : String(v);
        return `<div><div class="kv-label">${esc(k.replaceAll("_", " "))}</div><div class="kv-val">${esc(display)}</div></div>`;
      })
      .join("")}</div>`;
  }

  function renderOverviewTab(scan, isRunning) {
    const el = $("#tab-overview");
    if (isRunning && !(scan.module_results || []).length) {
      el.innerHTML = `<div class="empty-state">Collecting live OSINT intelligence… Results will appear here as soon as collectors finish.</div>`;
      return;
    }

    const breakdownHtml = (scan.score_breakdown || []).length
      ? `<div class="breakdown-list">${scan.score_breakdown
          .map(
            (b) => `
              <div class="breakdown-item">
                <div>
                  <div style="display:flex;align-items:center;gap:8px;margin-bottom:3px">
                    <span class="badge ${sevBadgeClass(b.severity)}">${esc(b.severity)}</span>
                    <strong>${esc(b.label)}</strong>
                  </div>
                  <div class="small muted">${esc(b.reason)}</div>
                </div>
                <div class="breakdown-pts">+${b.points}</div>
              </div>`
          )
          .join("")}</div>`
      : `<div class="empty-inline">No exposure risk points were triggered by the collectors that completed.</div>`;

    const modRows = (scan.module_results || [])
      .map(
        (m) => `
          <tr>
            <td><strong>${esc(m.module_name)}</strong></td>
            <td>${tierBadge(m.auth_tier, true)}</td>
            <td><span class="badge ${statusBadgeClass(m.status)}">${esc(m.status.replaceAll("_", " "))}</span></td>
            <td class="mono small">${m.duration_ms} ms${m.cached ? " · cached" : ""}</td>
            <td class="small muted">${esc(m.summary)}</td>
          </tr>`
      )
      .join("");

    el.innerHTML = `
      <div class="panel">
        <div class="panel-header">
          <div>
            <h3 class="panel-title">Explainable Exposure Score Breakdown</h3>
            <p class="panel-desc">Deterministic rule-based score derived strictly from observed evidence.</p>
          </div>
        </div>
        ${breakdownHtml}
      </div>

      <div class="panel">
        <div class="panel-header">
          <div>
            <h3 class="panel-title">Collector Execution Matrix</h3>
            <p class="panel-desc">Every enabled source is listed honestly — rate limits and missing free keys are never hidden.</p>
          </div>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr><th>Module</th><th>Tier</th><th>Status</th><th>Latency</th><th>Summary</th></tr>
            </thead>
            <tbody>${modRows || '<tr><td colspan="5" class="empty-cell">No collector results yet.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderGraphTab(graph, scan) {
    const el = $("#tab-graph");
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (nodes.length <= 1) {
      el.innerHTML = `<div class="empty-state">No correlated usernames, display names, services, or breaches were linked yet. Run a scan against a real email/phone to populate the graph.</div>`;
      return;
    }

    const colorMap = {
      target: "#22d3ee",
      name: "#10b981",
      handle: "#818cf8",
      service: "#38bdf8",
      breach: "#f43f5e",
      recovery: "#f59e0b",
      key: "#a78bfa",
      location: "#14b8a6",
    };

    const W = 820;
    const H = 500;
    const cx = W / 2;
    const cy = H / 2;
    const nonRoot = nodes.filter((n) => n.id !== "target");
    const coords = new Map();
    coords.set("target", { x: cx, y: cy });

    // Arrange non-root nodes in two clean concentric rings
    const inner = nonRoot.slice(0, 14);
    const outer = nonRoot.slice(14);
    inner.forEach((n, i) => {
      const a = (i / Math.max(1, inner.length)) * Math.PI * 2 - Math.PI / 2;
      coords.set(n.id, { x: cx + Math.cos(a) * 145, y: cy + Math.sin(a) * 130 });
    });
    outer.forEach((n, i) => {
      const a = (i / Math.max(1, outer.length)) * Math.PI * 2 - Math.PI / 2 + 0.18;
      coords.set(n.id, { x: cx + Math.cos(a) * 295, y: cy + Math.sin(a) * 205 });
    });

    const linesSvg = edges
      .map((e) => {
        const s = coords.get(e.source);
        const t = coords.get(e.target);
        if (!s || !t) return "";
        const dashed = e.relation === "possible_account" || e.relation === "prefix_lead" ? 'stroke-dasharray="4 4"' : "";
        return `<line class="graph-edge" data-src="${esc(e.source)}" data-dst="${esc(e.target)}" x1="${s.x.toFixed(1)}" y1="${s.y.toFixed(1)}" x2="${t.x.toFixed(1)}" y2="${t.y.toFixed(1)}" stroke="rgba(148,163,184,0.34)" stroke-width="1.3" ${dashed}><title>${esc(e.relation)}</title></line>`;
      })
      .join("");

    const nodesSvg = nodes
      .map((n) => {
        const pt = coords.get(n.id);
        if (!pt) return "";
        const col = colorMap[n.kind] || "#94a3b8";
        const r = n.kind === "target" ? 22 : 11;
        const short = n.label.length > 18 ? n.label.slice(0, 16) + "…" : n.label;
        const lblY = pt.y + r + 13;
        return `
          <g class="graph-node" data-nid="${esc(n.id)}">
            <circle cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="${r}" fill="${col}" fill-opacity="${n.kind === "target" ? "0.24" : "0.18"}" stroke="${col}" stroke-width="${n.kind === "target" ? "2.2" : "1.6"}">
              <title>${esc(n.kind.toUpperCase())}: ${esc(n.label)} (${esc(n.confidence)})</title>
            </circle>
            <text x="${pt.x.toFixed(1)}" y="${lblY.toFixed(1)}" text-anchor="middle" fill="currentColor" font-size="${n.kind === "target" ? "11" : "10"}" font-family="ui-monospace,Menlo,monospace">${esc(short)}</text>
          </g>`;
      })
      .join("");

    const listChips = (title, items) =>
      items && items.length
        ? `<div class="panel" style="padding:14px 16px;margin-bottom:0"><div class="kv-label" style="margin-bottom:7px">${esc(title)} (${items.length})</div><div class="chip-row">${items.map((x) => `<span class="data-chip">${esc(x)}</span>`).join("")}</div></div>`
        : "";

    el.innerHTML = `
      <div class="kpi-grid" style="margin-bottom:16px">
        ${listChips("Usernames & Handles", graph.usernames) || `<div class="kpi-card"><span class="kpi-label">Usernames</span><strong class="kpi-val mono cyan">0</strong></div>`}
        ${listChips("Display / Real Names", graph.display_names) || `<div class="kpi-card"><span class="kpi-label">Display Names</span><strong class="kpi-val mono emerald">0</strong></div>`}
        ${listChips("Linked Services", graph.services) || `<div class="kpi-card"><span class="kpi-label">Linked Services</span><strong class="kpi-val mono cyan">0</strong></div>`}
        ${listChips("Masked Recovery Hints", graph.recovery_hints) || `<div class="kpi-card"><span class="kpi-label">Recovery Hints</span><strong class="kpi-val mono amber">0</strong></div>`}
      </div>
      <div class="graph-wrap">
        <svg viewBox="0 0 ${W} ${H}" class="graph-svg" role="img" aria-label="Identity correlation graph for ${esc(scan.target_normalized)}">
          ${linesSvg}
          ${nodesSvg}
        </svg>
        <div class="graph-legend">
          ${Object.entries(colorMap).map(([k, c]) => `<span><i class="legend-dot" style="background:${c}"></i>${esc(k)}</span>`).join("")}
          <span>Dashed edge = low-confidence derived lead</span>
        </div>
      </div>`;

    // Interactive focus highlight on node hover
    const nodeEls = el.querySelectorAll("g.graph-node");
    const edgeEls = el.querySelectorAll("line.graph-edge");
    nodeEls.forEach((g) => {
      g.addEventListener("mouseenter", () => {
        const id = g.dataset.nid;
        const linked = new Set([id]);
        edgeEls.forEach((ln) => {
          const hit = ln.dataset.src === id || ln.dataset.dst === id;
          ln.style.opacity = hit ? "1" : "0.12";
          ln.style.stroke = hit ? "#f06418" : "rgba(148,163,184,0.34)";
          if (hit) {
            linked.add(ln.dataset.src);
            linked.add(ln.dataset.dst);
          }
        });
        nodeEls.forEach((other) => {
          other.style.opacity = linked.has(other.dataset.nid) ? "1" : "0.22";
        });
      });
      g.addEventListener("mouseleave", () => {
        edgeEls.forEach((ln) => {
          ln.style.opacity = "";
          ln.style.stroke = "rgba(148,163,184,0.34)";
        });
        nodeEls.forEach((other) => {
          other.style.opacity = "";
        });
      });
    });
  }

  function renderBreachesTab(breaches, scan) {
    const el = $("#tab-breaches");
    if (!breaches.length) {
      const note =
        scan.target_type === "phone"
          ? "No automated free phone-breach API returned matches (free coverage for phone breaches is limited — check the Pivot Links tab for manual verification)."
          : "No breaches or infostealer logs were reported by completed free collectors. Check the Overview matrix to confirm no source was rate-limited.";
      el.innerHTML = `<div class="empty-state">${esc(note)}</div>`;
      return;
    }

    el.innerHTML = `<div class="finding-grid">${breaches
      .map((f) => {
        const href = safeUrl(f.source_url);
        const classes = (f.data_classes || []).map((c) => `<span class="data-chip">${esc(c)}</span>`).join("");
        return `
          <article class="finding-card sev-${esc(f.severity)}">
            <div class="finding-top">
              <div>
                <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:5px">
                  <span class="badge ${sevBadgeClass(f.severity)}">${esc(f.severity)}</span>
                  <span class="badge badge-muted">${esc(f.category)}</span>
                </div>
                <h4 class="finding-title">${esc(f.title)}</h4>
              </div>
              <span class="badge badge-muted">${esc(f.confidence)}</span>
            </div>
            <p class="finding-summary">${esc(f.summary)}</p>
            ${classes ? `<div class="chip-row">${classes}</div>` : ""}
            ${renderKv(f.evidence)}
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              ${href ? `<a class="ext-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Source: ${esc(f.module_name)} ↗</a>` : ""}
              <button type="button" class="btn btn-ghost btn-xs" data-draft-erasure="${esc(f.title)}" data-draft-domain="${esc(f.evidence?.domain || "")}" data-draft-target="${esc(scan.target_normalized)}" data-draft-ctx="${esc(f.summary.slice(0, 140))}">Draft DPDP Erasure</button>
            </div>
          </article>`;
      })
      .join("")}</div>`;

    el.querySelectorAll("[data-draft-erasure]").forEach((btn) => {
      btn.addEventListener("click", () => prefillErasure(btn.dataset.draftErasure, btn.dataset.draftDomain, btn.dataset.draftTarget, btn.dataset.draftCtx));
    });
  }

  function renderAccountsTab(accounts, scan) {
    const el = $("#tab-accounts");
    const holeheMod = (scan.module_results || []).find((m) => m.module_id === "email_holehe");
    const ignorantMod = (scan.module_results || []).find((m) => m.module_id === "phone_ignorant");

    let html = "";
    if (accounts.length) {
      html += `<div class="finding-grid">${accounts
        .map((f) => {
          const href = safeUrl(f.source_url);
          const avatar = safeUrl(f.evidence?.avatar_url);
          return `
            <article class="finding-card">
              <div class="finding-top">
                <div class="profile-header">
                  ${avatar ? `<img class="avatar-img" src="${esc(avatar)}" alt="" loading="lazy" />` : ""}
                  <div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:4px">
                      <span class="badge badge-cyan">${esc(f.category)}</span>
                      <span class="badge badge-muted">${esc(f.confidence)}</span>
                    </div>
                    <h4 class="finding-title">${esc(f.title)}</h4>
                  </div>
                </div>
              </div>
              <p class="finding-summary">${esc(f.summary)}</p>
              ${renderKv({ ...f.evidence, avatar_url: undefined })}
              ${href ? `<a class="ext-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open Reference ↗</a>` : ""}
            </article>`;
        })
        .join("")}</div>`;
    } else {
      html += `<div class="empty-state">No public profiles, PGP keys, commits, or registration hits discovered.</div>`;
    }

    if (holeheMod && holeheMod.stats) {
      const rl = holeheMod.stats.rate_limited_domains || [];
      const nf = holeheMod.stats.not_found_domains || [];
      html += `
        <div class="panel" style="margin-top:18px">
          <h3 class="panel-title">Holehe Coverage Summary</h3>
          <p class="panel-desc">${esc(holeheMod.summary)}</p>
          ${rl.length ? `<div style="margin-top:12px"><div class="kv-label" style="margin-bottom:6px">Rate-Limited / Unknown (${rl.length})</div><div class="chip-row">${rl.map((d) => `<span class="data-chip">${esc(d)}</span>`).join("")}</div></div>` : ""}
          ${nf.length ? `<div style="margin-top:12px"><div class="kv-label" style="margin-bottom:6px">Checked — Not Registered (${nf.length}${holeheMod.stats.not_found > nf.length ? "+" : ""})</div><div class="chip-row">${nf.map((d) => `<span class="data-chip">${esc(d)}</span>`).join("")}</div></div>` : ""}
        </div>`;
    }

    if (ignorantMod && ignorantMod.stats) {
      const rl = ignorantMod.stats.rate_limited_domains || [];
      const nf = ignorantMod.stats.not_found_domains || [];
      html += `
        <div class="panel" style="margin-top:18px">
          <h3 class="panel-title">Ignorant Phone Coverage Summary</h3>
          <p class="panel-desc">${esc(ignorantMod.summary)}</p>
          ${rl.length ? `<div style="margin-top:12px"><div class="kv-label" style="margin-bottom:6px">Rate-Limited / Unknown (${rl.length})</div><div class="chip-row">${rl.map((d) => `<span class="data-chip">${esc(d)}</span>`).join("")}</div></div>` : ""}
          ${nf.length ? `<div style="margin-top:12px"><div class="kv-label" style="margin-bottom:6px">Checked — Not Registered (${nf.length})</div><div class="chip-row">${nf.map((d) => `<span class="data-chip">${esc(d)}</span>`).join("")}</div></div>` : ""}
        </div>`;
    }

    el.innerHTML = html;
  }

  function renderInfraTab(infra) {
    const el = $("#tab-infra");
    if (!infra.length) {
      el.innerHTML = `<div class="empty-state">No domain, telecom, or reputation records available.</div>`;
      return;
    }
    el.innerHTML = `<div class="finding-grid">${infra
      .map((f) => {
        const href = safeUrl(f.source_url);
        return `
          <article class="finding-card sev-${esc(f.severity)}">
            <div class="finding-top">
              <div>
                <div style="display:flex;gap:6px;margin-bottom:5px">
                  <span class="badge ${sevBadgeClass(f.severity)}">${esc(f.severity)}</span>
                  <span class="badge badge-indigo">${esc(f.category)}</span>
                </div>
                <h4 class="finding-title">${esc(f.title)}</h4>
              </div>
            </div>
            <p class="finding-summary">${esc(f.summary)}</p>
            ${renderKv(f.evidence)}
            ${href ? `<a class="ext-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open Source ↗</a>` : ""}
          </article>`;
      })
      .join("")}</div>`;
  }

  function renderDorksTab(dorks) {
    const el = $("#tab-dorks");
    if (!dorks.length) {
      el.innerHTML = `<div class="empty-state">No passive pivot links generated.</div>`;
      return;
    }
    el.innerHTML = `
      <div class="panel" style="margin-bottom:14px">
        <p class="panel-desc" style="margin:0">These links open externally in a new tab only when you click them — TraceLens never scrapes search engines or bypasses CAPTCHAs.</p>
      </div>
      <div class="finding-grid">${dorks
        .map((f) => {
          const href = safeUrl(f.source_url || f.evidence?.url);
          return `
            <article class="finding-card">
              <h4 class="finding-title">${esc(f.title)}</h4>
              <p class="finding-summary">${esc(f.summary)}</p>
              ${href ? `<a class="btn btn-secondary btn-sm" style="align-self:flex-start" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open Pivot Link ↗</a>` : ""}
            </article>`;
        })
        .join("")}</div>`;
  }

  function renderRemediationTab(rems) {
    const el = $("#tab-remediation");
    if (!rems.length) {
      el.innerHTML = `<div class="empty-state">No remediation actions generated yet.</div>`;
      return;
    }
    el.innerHTML = `<div class="rem-list">${rems
      .map((r) => {
        const href = safeUrl(r.action_url);
        return `
          <div class="rem-card prio-${esc(r.priority)}">
            <span class="badge ${sevBadgeClass(r.priority)}">${esc(r.priority)}</span>
            <h4>${esc(r.title)}</h4>
            <p>${esc(r.detail)}</p>
            ${href ? `<a class="ext-link" style="margin-top:8px" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open Security Settings ↗</a>` : ""}
          </div>`;
      })
      .join("")}</div>`;
  }

  /* History */
  async function loadHistory(query = "") {
    try {
      const data = await apiJson(`/api/scans?q=${encodeURIComponent(query)}`);
      const tbody = $("#history-tbody");
      const scans = data.scans || [];
      if (!scans.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No saved scans found.</td></tr>`;
        return;
      }
      tbody.innerHTML = scans
        .map((s) => {
          const displayTarget = state.maskHistoryTargets ? s.target_masked : s.target_normalized;
          return `
            <tr>
              <td class="mono">${esc(displayTarget)}</td>
              <td><span class="badge badge-indigo">${esc(s.target_type)}</span></td>
              <td class="mono" style="font-weight:700;color:${riskColor(s.risk_level)}">${s.exposure_score} (${esc(s.risk_level)})</td>
              <td class="mono">${s.breach_count}</td>
              <td class="mono">${s.account_count}</td>
              <td><span class="badge ${statusBadgeClass(s.status)}">${esc(s.status)}</span></td>
              <td class="small muted">${esc(formatDate(s.created_at))}</td>
              <td style="text-align:right;white-space:nowrap">
                <button class="btn btn-ghost btn-xs" data-open-scan="${esc(s.id)}">Open</button>
                <button class="btn btn-danger btn-xs" data-del-scan="${esc(s.id)}">Delete</button>
              </td>
            </tr>`;
        })
        .join("");

      tbody.querySelectorAll("[data-open-scan]").forEach((b) => {
        b.addEventListener("click", async () => {
          try {
            const full = await apiJson(`/api/scans/${encodeURIComponent(b.dataset.openScan)}`);
            closeStream();
            state.activeScan = full;
            $("#nav-results").disabled = false;
            switchView("results");
            updateProgressUI(full.modules_completed, full.modules_total, false);
            renderReport(full);
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });

      tbody.querySelectorAll("[data-del-scan]").forEach((b) => {
        b.addEventListener("click", async () => {
          try {
            await apiJson(`/api/scans/${encodeURIComponent(b.dataset.delScan)}`, { method: "DELETE" });
            toast("Scan deleted", "success");
            loadHistory($("#history-search").value);
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* Settings */
  async function loadSettings() {
    try {
      const s = await apiJson("/api/settings");
      state.settings = s;
      const list = $("#settings-key-list");
      list.innerHTML = (s.keys || [])
        .map((k) => {
          const href = safeUrl(k.url);
          return `
            <div class="key-card">
              <div class="key-top">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <strong>${esc(k.label)}</strong>
                  <span class="badge ${k.configured ? "badge-emerald" : "badge-muted"}">${k.configured ? "Configured" : "Not Set"}</span>
                  <span class="badge badge-cyan">${esc(k.tier)}</span>
                </div>
                ${href ? `<a class="ext-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Get Free Key ↗</a>` : ""}
              </div>
              <div class="small muted">${esc(k.description)}</div>
              <div class="key-input-row">
                <input
                  type="password"
                  class="text-input mono"
                  data-key-field="${esc(k.field)}"
                  placeholder="${k.configured ? `Saved: ${esc(k.preview)} (leave blank to keep)` : "Paste optional free-tier key…"}"
                  autocomplete="new-password"
                />
                ${k.configured ? `<button type="button" class="btn btn-danger btn-sm" data-clear-key="${esc(k.field)}">Remove</button>` : ""}
              </div>
            </div>`;
        })
        .join("");

      list.querySelectorAll("[data-clear-key]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const field = btn.dataset.clearKey;
          try {
            await apiJson("/api/settings", { method: "PUT", body: JSON.stringify({ [field]: "" }) });
            toast("Key removed", "success");
            await loadSettings();
            await loadModules();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });

      $("#set-phone-region").value = s.default_phone_region || "IN";
      $("#set-timeout").value = s.module_timeout_seconds ?? 18;
      $("#set-cache-ttl").value = s.cache_ttl_minutes ?? 60;
      $("#set-holehe-timeout").value = s.holehe_timeout_seconds ?? 22;
      $("#set-holehe-concurrency").value = s.holehe_concurrency ?? 12;
      $("#cache-count-label").textContent = String(s.cache_entries ?? 0);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function saveSettings(ev) {
    ev.preventDefault();
    const payload = {
      default_phone_region: $("#set-phone-region").value,
      module_timeout_seconds: Number($("#set-timeout").value),
      cache_ttl_minutes: Number($("#set-cache-ttl").value),
      holehe_timeout_seconds: Number($("#set-holehe-timeout").value),
      holehe_concurrency: Number($("#set-holehe-concurrency").value),
    };
    $$("input[data-key-field]").forEach((inp) => {
      const val = inp.value.trim();
      if (val) payload[inp.dataset.keyField] = val;
    });

    try {
      await apiJson("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
      toast("Settings saved locally to .env", "success");
      await loadSettings();
      await loadModules();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function loadCliTools() {
    const tbody = $("#tools-tbody");
    const badge = $("#tools-summary-badge");
    if (!tbody) return;
    try {
      const data = await apiJson("/api/tools");
      const tools = data.tools || [];
      const installed = tools.filter((t) => t.installed).length;
      if (badge) badge.textContent = `${installed} / ${tools.length} Detected`;
      tbody.innerHTML = tools
        .map(
          (t) => `
            <tr>
              <td class="mono"><strong>${esc(t.name)}</strong></td>
              <td><span class="badge ${t.installed ? "badge-emerald" : "badge-muted"}">${t.installed ? "Installed" : "Not Installed"}</span></td>
              <td class="small muted">${esc(t.purpose)}</td>
              <td class="mono small muted">${esc(t.installed ? t.path : t.install_hint)}</td>
            </tr>`
        )
        .join("");
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Failed to inspect CLI tools: ${esc(err.message)}</td></tr>`;
    }
  }

  /* Browser Audit & DPDP Erasure Studio */
  function prefillErasure(service, domain, target, context) {
    switchView("erasure");
    $("#er-service").value = service || "";
    $("#er-domain").value = domain || "";
    $("#er-target").value = target || "";
    $("#er-context").value = context || "";
    $("#er-service").scrollIntoView({ behavior: "smooth", block: "center" });
    toast("Pre-filled DPDP erasure draft — review before saving/sending.", "info");
  }

  async function runDomainAudit() {
    const raw = $("#audit-textarea").value.trim();
    if (!raw) {
      toast("Upload a CSV or paste at least one domain/URL.", "error");
      return;
    }
    const btn = $("#run-audit-btn");
    btn.disabled = true;
    btn.textContent = "Checking Breach Catalog…";
    try {
      const res = await apiJson("/api/audit/domains", {
        method: "POST",
        body: JSON.stringify({
          csv_or_domains: raw,
          force_refresh: $("#audit-refresh-checkbox").checked,
        }),
      });
      const wrap = $("#audit-results-wrap");
      const matchesHtml = res.matches.length
        ? `<div class="finding-grid">${res.matches
            .map(
              (m) => `
              <article class="finding-card ${m.has_password_exposure ? "sev-high" : "sev-medium"}">
                <div class="finding-top">
                  <div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:4px">
                      <span class="badge ${m.has_password_exposure ? "badge-rose" : "badge-amber"}">${m.has_password_exposure ? "Password Exposed" : "Breach Match"}</span>
                      <span class="badge badge-muted mono">${esc(m.breached_date)}</span>
                    </div>
                    <h4 class="finding-title">${esc(m.service_name)} (${esc(m.domain)})</h4>
                  </div>
                </div>
                <div class="chip-row">${(m.exposed_data || []).map((c) => `<span class="data-chip">${esc(c)}</span>`).join("")}</div>
                <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:4px">
                  ${safeUrl(m.delete_url) ? `<a class="btn btn-secondary btn-xs" href="${esc(safeUrl(m.delete_url))}" target="_blank" rel="noopener noreferrer">Official Delete Page ↗</a>` : ""}
                  <button type="button" class="btn btn-ghost btn-xs" data-audit-draft="${esc(m.service_name)}" data-audit-dom="${esc(m.domain)}" data-audit-date="${esc(m.breached_date)}">Draft DPDP Erasure</button>
                </div>
              </article>`
            )
            .join("")}</div>`
        : `<div class="empty-state">No saved-login domains matched the public breach catalog (${res.catalog_size} breaches checked).</div>`;

      wrap.innerHTML = `
        <div class="kpi-grid" style="margin-bottom:16px">
          <div class="kpi-card"><span class="kpi-label">Unique Domains</span><strong class="kpi-val mono cyan">${res.domains_scanned}</strong></div>
          <div class="kpi-card"><span class="kpi-label">Breach Matches</span><strong class="kpi-val mono rose">${res.breached_matches}</strong></div>
          <div class="kpi-card"><span class="kpi-label">No Match Found</span><strong class="kpi-val mono emerald">${res.clean_domains}</strong></div>
          <div class="kpi-card"><span class="kpi-label">Catalog Size</span><strong class="kpi-val mono">${res.catalog_size}</strong></div>
        </div>
        ${matchesHtml}`;

      wrap.querySelectorAll("[data-audit-draft]").forEach((b) => {
        b.addEventListener("click", () =>
          prefillErasure(
            b.dataset.auditDraft,
            b.dataset.auditDom,
            state.activeScan?.target_normalized || "",
            `Historical breach (${b.dataset.auditDate})`
          )
        );
      });
      toast(`Audited ${res.domains_scanned} unique domain(s) — ${res.breached_matches} match(es).`, "success");
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Check Domains Against Public Breaches";
    }
  }

  async function loadErasureDirectory() {
    const wrap = $("#erasure-directory");
    if (!wrap) return;
    try {
      const data = await apiJson("/api/erasure/directory");
      wrap.innerHTML = (data.services || [])
        .map((s) => {
          const delUrl = safeUrl(s.delete_url);
          const privUrl = safeUrl(s.privacy_url);
          return `
            <article class="finding-card">
              <h4 class="finding-title">${esc(s.name)}</h4>
              <p class="finding-summary">${esc(s.note)}</p>
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:4px">
                ${delUrl ? `<a class="btn btn-secondary btn-xs" href="${esc(delUrl)}" target="_blank" rel="noopener noreferrer">Delete Page ↗</a>` : ""}
                ${privUrl ? `<a class="ext-link" href="${esc(privUrl)}" target="_blank" rel="noopener noreferrer">Privacy Policy ↗</a>` : ""}
                <button type="button" class="btn btn-ghost btn-xs" data-dir-prefill="${esc(s.name)}" data-dir-dom="${esc(s.domain)}">Draft Email</button>
              </div>
            </article>`;
        })
        .join("");
      wrap.querySelectorAll("[data-dir-prefill]").forEach((b) => {
        b.addEventListener("click", () =>
          prefillErasure(b.dataset.dirPrefill, b.dataset.dirDom, state.activeScan?.target_normalized || "", "")
        );
      });
    } catch (err) {
      wrap.innerHTML = `<div class="empty-inline">Failed to load directory: ${esc(err.message)}</div>`;
    }
  }

  async function loadErasureRequests() {
    const wrap = $("#erasure-list");
    if (!wrap) return;
    try {
      const data = await apiJson("/api/erasure/requests");
      const list = data.requests || [];
      if (!list.length) {
        wrap.innerHTML = `<div class="empty-inline">No saved erasure drafts yet. Use the form above or click "Draft DPDP Erasure" on any breach card.</div>`;
        return;
      }
      wrap.innerHTML = list
        .map((it) => {
          const mailto = (it.mailto_url || "").startsWith("mailto:") ? it.mailto_url : "";
          const delUrl = safeUrl(it.delete_url);
          return `
            <div class="erasure-card">
              <div class="finding-top">
                <div>
                  <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:4px">
                    <span class="badge badge-cyan">${esc(it.framework.replace("_", " "))}</span>
                    <span class="badge badge-indigo">${esc(it.status.replace("_", " "))}</span>
                    <span class="mono small muted">Due: ${esc(it.follow_up_due || "—")}</span>
                  </div>
                  <strong>${esc(it.service_name)}</strong> · <span class="mono small">${esc(it.target_identifier)}</span>
                </div>
                <select class="text-input sm" style="flex:0 0 auto;min-width:140px" data-er-status="${esc(it.id)}">
                  ${["drafted", "sent", "awaiting_reply", "follow_up", "removed", "rejected"]
                    .map((st) => `<option value="${st}" ${it.status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`)
                    .join("")}
                </select>
              </div>
              <pre class="erasure-body mono">${esc(it.body)}</pre>
              <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                ${mailto ? `<a class="btn btn-primary btn-xs" href="${esc(mailto)}">Open in Mail App ↗</a>` : ""}
                <button type="button" class="btn btn-secondary btn-xs" data-er-copy="${esc(it.id)}">Copy Draft</button>
                ${delUrl ? `<a class="btn btn-ghost btn-xs" href="${esc(delUrl)}" target="_blank" rel="noopener noreferrer">Official Delete Page ↗</a>` : ""}
                <button type="button" class="btn btn-danger btn-xs" data-er-del="${esc(it.id)}">Delete</button>
              </div>
            </div>`;
        })
        .join("");

      const byId = new Map(list.map((x) => [x.id, x]));
      wrap.querySelectorAll("[data-er-status]").forEach((sel) => {
        sel.addEventListener("change", async () => {
          try {
            await apiJson(`/api/erasure/requests/${encodeURIComponent(sel.dataset.erStatus)}`, {
              method: "PATCH",
              body: JSON.stringify({ status: sel.value }),
            });
            toast("Status updated", "success");
            loadErasureRequests();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
      wrap.querySelectorAll("[data-er-copy]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const item = byId.get(btn.dataset.erCopy);
          if (!item) return;
          try {
            await navigator.clipboard.writeText(`${item.subject}\n\n${item.body}`);
            toast("Draft copied to clipboard", "success");
          } catch {
            toast("Clipboard copy blocked", "error");
          }
        });
      });
      wrap.querySelectorAll("[data-er-del]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            await apiJson(`/api/erasure/requests/${encodeURIComponent(btn.dataset.erDel)}`, { method: "DELETE" });
            toast("Draft deleted", "success");
            loadErasureRequests();
          } catch (err) {
            toast(err.message, "error");
          }
        });
      });
    } catch (err) {
      wrap.innerHTML = `<div class="empty-inline">Failed to load drafts: ${esc(err.message)}</div>`;
    }
  }

  /* Bind Events */
  function bindEvents() {
    $$(".chap-btn, .nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (!btn.disabled) switchView(btn.dataset.view);
      });
    });

    $$(".mode-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.mode = pill.dataset.mode;
        $$(".mode-pill").forEach((p) => p.classList.toggle("active", p === pill));
        $("#phone-region").classList.toggle("hidden", state.mode !== "phone" && state.detectedType !== "phone");
        renderModuleGrid();
        scheduleDetect();
      });
    });

    $("#target-input").addEventListener("input", scheduleDetect);
    $("#phone-region").addEventListener("change", scheduleDetect);
    $("#scan-form").addEventListener("submit", submitScan);

    $("#btn-select-all").addEventListener("click", () => {
      const ft = currentFilterType();
      state.modules
        .filter((m) => !ft || m.target_types.includes(ft))
        .forEach((m) => state.selectedModuleIds.add(m.id));
      renderModuleGrid();
    });

    $("#btn-select-recommended").addEventListener("click", () => {
      const ft = currentFilterType();
      state.modules
        .filter((m) => !ft || m.target_types.includes(ft))
        .forEach((m) => {
          if (m.auth_tier !== "free_tier_key") state.selectedModuleIds.add(m.id);
          else state.selectedModuleIds.delete(m.id);
        });
      renderModuleGrid();
    });

    $("#cancel-scan-btn").addEventListener("click", async () => {
      if (!state.activeScan) return;
      await apiJson(`/api/scans/${encodeURIComponent(state.activeScan.id)}/cancel`, { method: "POST" });
      toast("Cancellation requested…", "info");
    });

    // Report tabs
    $$(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const key = tab.dataset.tab;
        $$(".tab").forEach((t) => t.classList.toggle("active", t === tab));
        $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${key}`));
      });
    });

    // Report toolbar actions
    $("#toggle-mask-btn").addEventListener("click", () => {
      state.maskReportTarget = !state.maskReportTarget;
      if (state.activeScan) renderReport(state.activeScan);
    });

    $("#copy-target-btn").addEventListener("click", async () => {
      if (!state.activeScan) return;
      try {
        await navigator.clipboard.writeText(state.activeScan.target_normalized);
        toast("Target copied", "success");
      } catch {
        toast("Clipboard copy blocked by browser", "error");
      }
    });

    $("#export-json-btn").addEventListener("click", () => {
      if (!state.activeScan) return;
      window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=json`;
    });
    $("#export-csv-btn").addEventListener("click", () => {
      if (!state.activeScan) return;
      window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=csv`;
    });
    $("#export-html-btn").addEventListener("click", () => {
      if (!state.activeScan) return;
      window.open(`/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=html&inline=true`, "_blank", "noopener,noreferrer");
    });
    $("#new-scan-from-report-btn").addEventListener("click", () => switchView("scan"));

    // History actions
    let searchTimer = null;
    $("#history-search").addEventListener("input", (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadHistory(e.target.value), 180);
    });
    $("#history-mask-toggle").addEventListener("click", (e) => {
      state.maskHistoryTargets = !state.maskHistoryTargets;
      e.target.textContent = state.maskHistoryTargets ? "Reveal Targets" : "Mask Targets";
      loadHistory($("#history-search").value);
    });
    $("#clear-history-btn").addEventListener("click", async (e) => {
      if (!state.confirmClearHistory) {
        state.confirmClearHistory = true;
        e.target.textContent = "Click Again to Wipe";
        setTimeout(() => {
          state.confirmClearHistory = false;
          e.target.textContent = "Clear All";
        }, 3500);
        return;
      }
      state.confirmClearHistory = false;
      e.target.textContent = "Clear All";
      try {
        await apiJson("/api/scans", { method: "DELETE" });
        toast("History cleared", "success");
        loadHistory();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Browser CSV audit & Erasure Studio
    $("#run-audit-btn").addEventListener("click", runDomainAudit);
    $("#audit-file-input").addEventListener("change", async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      $("#audit-file-label").textContent = file.name;
      $("#audit-textarea").value = await file.text();
    });
    $("#erasure-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiJson("/api/erasure/requests", {
          method: "POST",
          body: JSON.stringify({
            scan_id: state.activeScan?.id || null,
            service_name: $("#er-service").value.trim(),
            service_domain: $("#er-domain").value.trim() || null,
            target_identifier: $("#er-target").value.trim(),
            framework: $("#er-framework").value,
            recipient_email: $("#er-recipient").value.trim() || null,
            requester_name: $("#er-name").value.trim() || null,
            breach_context: $("#er-context").value.trim() || null,
          }),
        });
        toast("Erasure draft saved — review and launch in your mail app.", "success");
        loadErasureRequests();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Settings
    $("#settings-form").addEventListener("submit", saveSettings);
    $("#clear-cache-btn").addEventListener("click", async () => {
      try {
        const res = await apiJson("/api/cache", { method: "DELETE" });
        toast(`Cleared ${res.cleared_entries} cached response(s)`, "success");
        loadSettings();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  initTheme();
  bindEvents();
  loadHealth();
  loadModules();

  if (window.TraceLensMotion) {
    window.TraceLensMotion.initDotCanvas();
    window.TraceLensMotion.initTimecode();
    window.TraceLensMotion.initTerminal({
      switchView,
      toggleTheme: () => $("#theme-toggle").click(),
      prefillAndFocusScan: (val) => {
        switchView("scan");
        $("#target-input").value = val;
        scheduleDetect();
        $("#target-input").focus();
      },
    });
    window.TraceLensMotion.playLoader();
  }
})();
