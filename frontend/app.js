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
    results: ["Intelligence Report", "Live collector stream, exposure score breakdown, and pivot links."],
    history: ["Scan History", "Search, re-open, export, or delete locally persisted SQLite assessments."],
    settings: ["Settings & Free Keys", "Optional free-tier keys and runtime rate limits. Zero paid APIs required."],
    about: ["About & Ethics", "OSINT methodology, honesty guarantees, and authorized-use notice."],
  };

  function switchView(viewName) {
    state.view = viewName;
    $$(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`#view-${viewName}`);
    if (target) target.classList.add("active");
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
    const [title, sub] = VIEW_META[viewName] || ["TraceLens", ""];
    $("#page-title").textContent = title;
    $("#page-subtitle").textContent = sub;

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
    $("#theme-icon").textContent = theme === "dark" ? "☀" : "☾";
    $("#theme-label").textContent = theme === "dark" ? "Switch to Light" : "Switch to Dark";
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
    $("#gauge-score").textContent = String(scan.exposure_score);
    $("#gauge-score").style.color = col;
    $("#gauge-risk").textContent = scan.risk_level;
    $("#gauge-risk").style.color = col;

    // KPIs
    $("#kpi-breaches").textContent = String(scan.breach_count);
    $("#kpi-stealers").textContent = String(scan.infostealer_count);
    $("#kpi-accounts").textContent = String(scan.account_count);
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

    $("#tc-breaches").textContent = String(breaches.length);
    $("#tc-accounts").textContent = String(accounts.length);
    $("#tc-infra").textContent = String(infra.length);
    $("#tc-dorks").textContent = String(dorks.length);
    $("#tc-remediation").textContent = String(rems.length);

    renderOverviewTab(scan, isRunning);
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
            ${href ? `<a class="ext-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Source: ${esc(f.module_name)} ↗</a>` : ""}
          </article>`;
      })
      .join("")}</div>`;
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

  /* Bind Events */
  function bindEvents() {
    $$(".nav-item").forEach((btn) => {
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
})();
