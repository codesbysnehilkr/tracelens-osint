(() => {
  "use strict";

  const state = {
    view: "scan",
    mode: "auto",
    detectedType: null,
    modules: [],
    selectedModuleIds: new Set(),
    activeScan: null,
    eventSource: null,
    maskReportTarget: false,
    maskHistoryTargets: false,
    confirmClearHistory: false,
  };

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  const esc = (v) =>
    String(v ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");

  const safeUrl = (u) => {
    if (!u || typeof u !== "string") return null;
    const t = u.trim();
    return t.startsWith("https://") || t.startsWith("http://") ? t : null;
  };

  function toast(msg, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("#toast-stack").appendChild(el);
    setTimeout(() => el.remove(), 3000);
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try { return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); }
    catch { return iso; }
  }

  function riskColor(risk) {
    return {
      Critical: "var(--red)",
      High: "var(--red)",
      Moderate: "var(--amber)",
      Low: "var(--green)",
      Minimal: "var(--accent)",
    }[risk] || "var(--accent)";
  }

  function statusTone(st) {
    if (st === "not_found" || st === "completed") return "ok";
    if (st === "found" || st === "error" || st === "failed") return "crit";
    if (st === "rate_limited" || st === "cancelled") return "warn";
    return "";
  }

  function switchView(name) {
    state.view = name;
    $$(".view").forEach((v) => v.classList.remove("active"));
    const target = $(`#view-${name}`);
    if (target) target.classList.add("active");
    $$(".nav-link").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    window.scrollTo({ top: 0, behavior: "instant" });

    if (name === "history") loadHistory($("#history-search").value);
    if (name === "erasure") {
      loadErasureRequests();
      loadErasureDirectory();
    }
    if (name === "settings") {
      loadSettings();
      loadCliTools();
    }
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $("#theme-icon").innerHTML =
      theme === "light"
        ? '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
        : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>';
  }

  function initTheme() {
    applyTheme(localStorage.getItem("tracelens_theme") || "light");
    $("#theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
      applyTheme(next);
      localStorage.setItem("tracelens_theme", next);
    });
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (!resp.ok) {
      let detail = `Error ${resp.status}`;
      try { const b = await resp.json(); detail = b.detail || b.error || detail; } catch {}
      throw new Error(detail);
    }
    return resp.json();
  }

  /* Modules */
  async function loadModules() {
    try {
      const data = await apiJson("/api/modules");
      state.modules = data.modules || [];
      if (!state.selectedModuleIds.size) {
        state.modules.forEach((m) => { if (m.default_enabled) state.selectedModuleIds.add(m.id); });
      }
      renderSources();
    } catch {}
  }

  function currentFilterType() {
    if (state.mode === "email" || state.mode === "phone") return state.mode;
    return state.detectedType;
  }

  function renderSources() {
    const ft = currentFilterType();
    const list = ft ? state.modules.filter((m) => m.target_types.includes(ft)) : state.modules;
    $("#module-panel-desc").textContent = `${list.length} ${ft || "free"} source${list.length === 1 ? "" : "s"}`;
    const grid = $("#module-grid");
    grid.innerHTML = list
      .map((m) => {
        const tier = m.auth_tier === "offline" ? "Offline" : m.auth_tier === "free_keyless" ? "Free" : m.configured ? "Key set" : "Key opt.";
        return `
          <label class="source-row">
            <span class="source-row-left">
              <input type="checkbox" data-mod-id="${esc(m.id)}" ${state.selectedModuleIds.has(m.id) ? "checked" : ""} />
              <span class="source-name">${esc(m.name)}</span>
            </span>
            <span class="source-tier">${esc(tier)}</span>
          </label>`;
      })
      .join("");
    grid.querySelectorAll("input[data-mod-id]").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) state.selectedModuleIds.add(cb.dataset.modId);
        else state.selectedModuleIds.delete(cb.dataset.modId);
      });
    });
  }

  /* Live detect */
  let detectTimer = null;
  function scheduleDetect() {
    clearTimeout(detectTimer);
    detectTimer = setTimeout(runDetect, 180);
  }

  async function runDetect() {
    const val = $("#target-input").value.trim();
    const tag = $("#detect-chip");
    const hint = $("#detect-hint");
    if (!val) {
      tag.classList.add("hidden");
      hint.textContent = "";
      hint.className = "search-meta";
      state.detectedType = null;
      renderSources();
      return;
    }
    try {
      const res = await apiJson("/api/detect", {
        method: "POST",
        body: JSON.stringify({ value: val, phone_region: $("#phone-region").value }),
      });
      state.detectedType = state.mode === "auto" ? res.detected : state.mode;
      if (res.detected) {
        tag.classList.remove("hidden");
        tag.textContent = res.valid ? res.detected : "invalid";
        tag.className = `detect-tag ${res.valid ? "" : "invalid"}`;
      } else {
        tag.classList.add("hidden");
      }
      if (res.valid) {
        hint.className = "search-meta ok";
        const extra = res.details?.provider || res.details?.region_code || "";
        hint.textContent = `${res.normalized}${extra ? ` · ${extra}` : ""}`;
      } else {
        hint.className = "search-meta error";
        hint.textContent = res.hint || "";
      }
      renderSources();
    } catch {}
  }

  /* Scans & SSE */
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
      toast("Confirm you have permission to check this identifier.", "error");
      return;
    }
    const ft = currentFilterType();
    const enabled = state.modules
      .filter((m) => (!ft || m.target_types.includes(ft)) && state.selectedModuleIds.has(m.id))
      .map((m) => m.id);
    if (!enabled.length) {
      toast("Select at least one source under Options.", "error");
      return;
    }
    const btn = $("#start-scan-btn");
    btn.disabled = true;
    try {
      const scan = await apiJson("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          target,
          target_type: state.mode === "auto" ? null : state.mode,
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
    $("#nav-results").classList.remove("hidden");
    switchView("results");
    renderReport(initialScan);
    updateProgress(0, initialScan.modules_total, true);

    let done = 0;
    const total = initialScan.modules_total;
    const es = new EventSource(`/api/scans/${encodeURIComponent(initialScan.id)}/stream`);
    state.eventSource = es;

    es.addEventListener("module_completed", () => {
      done += 1;
      updateProgress(done, total, true);
    });
    es.addEventListener("scan_completed", (e) => {
      const { scan } = JSON.parse(e.data);
      closeStream();
      state.activeScan = scan;
      updateProgress(scan.modules_completed, scan.modules_total, false);
      renderReport(scan);
    });
    es.addEventListener("scan_failed", (e) => {
      const data = JSON.parse(e.data);
      closeStream();
      updateProgress(0, 0, false);
      toast(data.error || "Scan failed", "error");
    });
  }

  function updateProgress(done, total, show) {
    $("#progress-banner").classList.toggle("hidden", !show);
    if (!show) return;
    $("#progress-count").textContent = `${done} / ${total}`;
    $("#progress-fill").style.width = `${total > 0 ? Math.round((done / total) * 100) : 0}%`;
    $("#progress-label").textContent = done >= total ? "Finishing…" : "Checking sources…";
  }

  /* Render Report */
  function renderKv(obj) {
    const entries = Object.entries(obj || {}).filter(
      ([k, v]) => k !== "avatar_url" && v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length)
    );
    if (!entries.length) return "";
    return `<div class="kv">${entries
      .slice(0, 10)
      .map(([k, v]) => {
        const val = Array.isArray(v) ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v);
        return `<div><div class="kv-k">${esc(k.replaceAll("_", " "))}</div><div class="kv-v">${esc(val)}</div></div>`;
      })
      .join("")}</div>`;
  }

  function renderReport(scan) {
    if (!scan) return;
    $("#report-type-badge").textContent = scan.target_type.toUpperCase();
    $("#report-target-text").textContent = state.maskReportTarget ? scan.target_masked : scan.target_normalized;
    $("#toggle-mask-btn").textContent = state.maskReportTarget ? "Reveal" : "Mask";
    $("#report-sub-meta").textContent = `${formatDate(scan.completed_at || scan.created_at)} · ${(scan.duration_ms / 1000).toFixed(1)}s`;

    const col = riskColor(scan.risk_level);
    $("#gauge-score").textContent = String(scan.exposure_score);
    $("#gauge-risk").textContent = scan.risk_level;
    $("#gauge-risk").style.color = col;
    const bar = $("#score-bar-fill");
    bar.style.width = `${Math.max(0, Math.min(100, scan.exposure_score))}%`;
    bar.style.background = col;

    $("#kpi-breaches").textContent = String(scan.breach_count);
    $("#kpi-stealers").textContent = String(scan.infostealer_count);
    $("#kpi-accounts").textContent = String(scan.account_count);
    $("#kpi-modules").textContent = `${scan.modules_completed}/${scan.modules_total}`;

    const findings = scan.findings || [];
    const breaches = findings.filter((f) => (f.category === "breach" || f.category === "infostealer") && f.status === "found");
    const accounts = findings.filter((f) => ["account", "profile", "identity"].includes(f.category) && f.status === "found");
    const infra = findings.filter((f) => ["domain", "telecom", "reputation", "coverage"].includes(f.category));
    const dorks = findings.filter((f) => f.category === "dork");
    const rems = scan.remediations || [];
    const graph = scan.identity_graph || { nodes: [], edges: [], usernames: [], display_names: [], services: [], recovery_hints: [] };

    renderOverview(scan);
    renderGraph(graph, scan);
    renderBreaches(breaches, scan);
    renderAccounts(accounts, scan);
    renderInfra(infra);
    renderDorks(dorks);
    renderActions(rems);
  }

  function renderOverview(scan) {
    const el = $("#tab-overview");
    const bd = scan.score_breakdown || [];
    const bdHtml = bd.length
      ? `<h3 class="list-heading">Score breakdown</h3><div class="group-list">${bd
          .map((b) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(b.label)}</div><div class="row-desc">${esc(b.reason)}</div></div><div class="row-side mono">+${b.points}</div></div>`)
          .join("")}</div>`
      : "";
    const mods = (scan.module_results || [])
      .map((m) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(m.module_name)}</div><div class="row-desc">${esc(m.summary)}</div></div><div class="row-side"><span class="status-dot ${statusTone(m.status)}">${esc(m.status.replaceAll("_", " "))}</span><span class="mono small muted">${m.duration_ms}ms</span></div></div>`)
      .join("");
    el.innerHTML = `${bdHtml}<h3 class="list-heading">Sources</h3><div class="group-list">${mods || '<div class="row-item"><span class="muted">Running checks…</span></div>'}</div>`;
  }

  function renderGraph(graph, scan) {
    const el = $("#tab-graph");
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];
    if (nodes.length <= 1) {
      el.innerHTML = `<div class="empty">No correlated names, handles, services, or breaches found yet.</div>`;
      return;
    }
    const colors = { target: "#0071e3", name: "#1d8348", handle: "#5856d6", service: "#2997ff", breach: "#d70015", recovery: "#b25000", key: "#8e44ad", location: "#0f766e" };
    const W = 720, H = 440, cx = W / 2, cy = H / 2;
    const coords = new Map([["target", { x: cx, y: cy }]]);
    const rest = nodes.filter((n) => n.id !== "target");
    const inner = rest.slice(0, 12);
    const outer = rest.slice(12);
    inner.forEach((n, i) => {
      const a = (i / Math.max(1, inner.length)) * Math.PI * 2 - Math.PI / 2;
      coords.set(n.id, { x: cx + Math.cos(a) * 125, y: cy + Math.sin(a) * 115 });
    });
    outer.forEach((n, i) => {
      const a = (i / Math.max(1, outer.length)) * Math.PI * 2 - Math.PI / 2 + 0.2;
      coords.set(n.id, { x: cx + Math.cos(a) * 260, y: cy + Math.sin(a) * 180 });
    });
    const lines = edges
      .map((e) => {
        const s = coords.get(e.source), t = coords.get(e.target);
        if (!s || !t) return "";
        const dash = e.relation === "possible_account" || e.relation === "prefix_lead" ? 'stroke-dasharray="3 4"' : "";
        return `<line class="graph-edge" data-src="${esc(e.source)}" data-dst="${esc(e.target)}" x1="${s.x.toFixed(1)}" y1="${s.y.toFixed(1)}" x2="${t.x.toFixed(1)}" y2="${t.y.toFixed(1)}" stroke="currentColor" stroke-opacity="0.18" stroke-width="1.2" ${dash}/>`;
      })
      .join("");
    const dots = nodes
      .map((n) => {
        const p = coords.get(n.id);
        if (!p) return "";
        const c = colors[n.kind] || "#6e6e73";
        const r = n.kind === "target" ? 16 : 8;
        const lbl = n.label.length > 16 ? n.label.slice(0, 14) + "…" : n.label;
        return `<g class="graph-node" data-nid="${esc(n.id)}"><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" fill="${c}" fill-opacity="0.88"><title>${esc(n.kind)}: ${esc(n.label)}</title></circle><text x="${p.x.toFixed(1)}" y="${(p.y + r + 13).toFixed(1)}" text-anchor="middle" fill="currentColor" font-size="10.5">${esc(lbl)}</text></g>`;
      })
      .join("");
    const chipRow = (label, arr) =>
      arr?.length ? `<div class="row-item"><div class="row-main"><div class="row-title">${label}</div><div class="chips">${arr.map((x) => `<span class="chip">${esc(x)}</span>`).join("")}</div></div></div>` : "";
    const metaList = [chipRow("Usernames", graph.usernames), chipRow("Names", graph.display_names), chipRow("Services", graph.services), chipRow("Recovery hints", graph.recovery_hints)].filter(Boolean).join("");
    el.innerHTML = `<div class="graph-box"><svg viewBox="0 0 ${W} ${H}" class="graph-svg" role="img" aria-label="Identity graph for ${esc(scan.target_normalized)}">${lines}${dots}</svg><div class="graph-legend">${Object.entries(colors).map(([k, c]) => `<span><i class="legend-dot" style="background:${c}"></i>${k}</span>`).join("")}</div></div>${metaList ? `<div class="group-list" style="margin-top:16px">${metaList}</div>` : ""}`;

    const nEls = el.querySelectorAll("g.graph-node");
    const eEls = el.querySelectorAll("line.graph-edge");
    nEls.forEach((g) => {
      g.addEventListener("mouseenter", () => {
        const id = g.dataset.nid;
        const rel = new Set([id]);
        eEls.forEach((ln) => {
          const hit = ln.dataset.src === id || ln.dataset.dst === id;
          ln.style.opacity = hit ? "0.9" : "0.08";
          ln.style.stroke = hit ? "var(--accent)" : "currentColor";
          if (hit) { rel.add(ln.dataset.src); rel.add(ln.dataset.dst); }
        });
        nEls.forEach((o) => { o.style.opacity = rel.has(o.dataset.nid) ? "1" : "0.2"; });
      });
      g.addEventListener("mouseleave", () => {
        eEls.forEach((ln) => { ln.style.opacity = ""; ln.style.stroke = "currentColor"; });
        nEls.forEach((o) => { o.style.opacity = ""; });
      });
    });
  }

  function renderBreaches(breaches, scan) {
    const el = $("#tab-breaches");
    if (!breaches.length) {
      el.innerHTML = `<div class="empty">${scan.target_type === "phone" ? "No free live phone-breach API returned matches. Check Links for Indian official portals." : "No breaches reported by completed sources."}</div>`;
      return;
    }
    el.innerHTML = `<div class="group-list">${breaches
      .map((f) => {
        const chips = (f.data_classes || []).map((c) => `<span class="chip">${esc(c)}</span>`).join("");
        return `<div class="row-item"><div class="row-main"><div class="row-title">${esc(f.title)}</div><div class="row-desc">${esc(f.summary)}</div>${chips ? `<div class="chips">${chips}</div>` : ""}${renderKv(f.evidence)}</div><div class="row-side"><span class="status-dot crit">${esc(f.severity)}</span><button type="button" class="btn-subtle" data-draft="${esc(f.title)}" data-dom="${esc(f.evidence?.domain || "")}" data-tgt="${esc(scan.target_normalized)}" data-ctx="${esc(f.summary.slice(0, 120))}">Request removal</button></div></div>`;
      })
      .join("")}</div>`;
    el.querySelectorAll("[data-draft]").forEach((b) => {
      b.addEventListener("click", () => prefillErasure(b.dataset.draft, b.dataset.dom, b.dataset.tgt, b.dataset.ctx));
    });
  }

  function renderAccounts(accounts, scan) {
    const el = $("#tab-accounts");
    const items = accounts
      .map((f) => {
        const av = safeUrl(f.evidence?.avatar_url);
        const href = safeUrl(f.source_url);
        return `<div class="row-item">${av ? `<img class="avatar" src="${esc(av)}" alt="" loading="lazy" />` : ""}<div class="row-main"><div class="row-title">${esc(f.title)}</div><div class="row-desc">${esc(f.summary)}</div>${renderKv(f.evidence)}</div><div class="row-side"><span class="muted small">${esc(f.confidence)}</span>${href ? `<a class="btn-subtle" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open</a>` : ""}</div></div>`;
      })
      .join("");
    const holehe = (scan.module_results || []).find((m) => m.module_id === "email_holehe");
    const ignorant = (scan.module_results || []).find((m) => m.module_id === "phone_ignorant");
    const extra = [holehe, ignorant]
      .filter((m) => m && m.stats)
      .map((m) => `<h3 class="list-heading">${esc(m.module_name)}</h3><div class="group-card"><div class="row-desc">${esc(m.summary)}</div>${m.stats.rate_limited_domains?.length ? `<div class="chips">${m.stats.rate_limited_domains.map((d) => `<span class="chip">${esc(d)}</span>`).join("")}</div>` : ""}</div>`)
      .join("");
    el.innerHTML = `${items ? `<div class="group-list">${items}</div>` : '<div class="empty">No public profiles or registered accounts discovered.</div>'}${extra}`;
  }

  function renderInfra(infra) {
    const el = $("#tab-infra");
    if (!infra.length) {
      el.innerHTML = `<div class="empty">No domain or telecom metadata available.</div>`;
      return;
    }
    el.innerHTML = `<div class="group-list">${infra
      .map((f) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(f.title)}</div><div class="row-desc">${esc(f.summary)}</div>${renderKv(f.evidence)}</div></div>`)
      .join("")}</div>`;
  }

  function renderDorks(dorks) {
    const el = $("#tab-dorks");
    if (!dorks.length) {
      el.innerHTML = `<div class="empty">No links generated.</div>`;
      return;
    }
    el.innerHTML = `<div class="group-list">${dorks
      .map((f) => {
        const href = safeUrl(f.source_url || f.evidence?.url);
        return `<div class="row-item"><div class="row-main"><div class="row-title">${esc(f.title)}</div><div class="row-desc">${esc(f.summary)}</div></div><div class="row-side">${href ? `<a class="btn-subtle" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open</a>` : ""}</div></div>`;
      })
      .join("")}</div>`;
  }

  function renderActions(rems) {
    const el = $("#tab-remediation");
    if (!rems.length) {
      el.innerHTML = `<div class="empty">No recommended actions.</div>`;
      return;
    }
    el.innerHTML = `<div class="group-list">${rems
      .map((r) => {
        const href = safeUrl(r.action_url);
        return `<div class="row-item"><div class="row-main"><div class="row-title">${esc(r.title)}</div><div class="row-desc">${esc(r.detail)}</div></div><div class="row-side"><span class="status-dot ${r.priority === "critical" || r.priority === "high" ? "crit" : r.priority === "medium" ? "warn" : "ok"}">${esc(r.priority)}</span>${href ? `<a class="btn-subtle" href="${esc(href)}" target="_blank" rel="noopener noreferrer">Open</a>` : ""}</div></div>`;
      })
      .join("")}</div>`;
  }

  /* Audit */
  async function runDomainAudit() {
    const raw = $("#audit-textarea").value.trim();
    if (!raw) return toast("Choose a CSV or paste domains first.", "error");
    const btn = $("#run-audit-btn");
    btn.disabled = true;
    try {
      const res = await apiJson("/api/audit/domains", {
        method: "POST",
        body: JSON.stringify({ csv_or_domains: raw, force_refresh: $("#audit-refresh-checkbox").checked }),
      });
      const rows = res.matches.length
        ? `<div class="group-list">${res.matches
            .map((m) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(m.service_name)} · <span class="muted">${esc(m.domain)}</span></div><div class="row-desc">${esc(m.breached_date)} · ${m.has_password_exposure ? "Passwords exposed" : "Breach recorded"}</div><div class="chips">${(m.exposed_data || []).map((c) => `<span class="chip">${esc(c)}</span>`).join("")}</div></div><div class="row-side">${safeUrl(m.delete_url) ? `<a class="btn-subtle" href="${esc(safeUrl(m.delete_url))}" target="_blank" rel="noopener noreferrer">Delete page</a>` : ""}<button type="button" class="btn-subtle" data-adraft="${esc(m.service_name)}" data-adom="${esc(m.domain)}" data-adate="${esc(m.breached_date)}">Draft</button></div></div>`)
            .join("")}</div>`
        : `<div class="empty">No matches among ${res.catalog_size} public breaches.</div>`;
      $("#audit-results-wrap").innerHTML = `<p class="muted small" style="margin:0 0 10px">${res.domains_scanned} domains checked · ${res.breached_matches} breach match(es) · Passwords discarded</p>${rows}`;
      $("#audit-results-wrap").querySelectorAll("[data-adraft]").forEach((b) => {
        b.addEventListener("click", () => prefillErasure(b.dataset.adraft, b.dataset.adom, state.activeScan?.target_normalized || "", `Breach (${b.dataset.adate})`));
      });
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  }

  /* Erasure */
  function prefillErasure(service, domain, target, context) {
    switchView("erasure");
    $("#er-service").value = service || "";
    $("#er-domain").value = domain || "";
    $("#er-target").value = target || "";
    $("#er-context").value = context || "";
  }

  async function loadErasureDirectory() {
    const wrap = $("#erasure-directory");
    try {
      const data = await apiJson("/api/erasure/directory");
      wrap.innerHTML = (data.services || [])
        .map((s) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(s.name)}</div><div class="row-desc">${esc(s.note)}</div></div><div class="row-side">${safeUrl(s.delete_url) ? `<a class="btn-subtle" href="${esc(safeUrl(s.delete_url))}" target="_blank" rel="noopener noreferrer">Open</a>` : ""}<button type="button" class="btn-subtle" data-dp="${esc(s.name)}" data-dd="${esc(s.domain)}">Draft</button></div></div>`)
        .join("");
      wrap.querySelectorAll("[data-dp]").forEach((b) => {
        b.addEventListener("click", () => prefillErasure(b.dataset.dp, b.dataset.dd, state.activeScan?.target_normalized || "", ""));
      });
    } catch {}
  }

  async function loadErasureRequests() {
    const wrap = $("#erasure-list");
    try {
      const data = await apiJson("/api/erasure/requests");
      const list = data.requests || [];
      if (!list.length) {
        wrap.innerHTML = `<div class="row-item"><span class="muted">No saved drafts yet.</span></div>`;
        return;
      }
      wrap.innerHTML = list
        .map((it) => {
          const mailto = (it.mailto_url || "").startsWith("mailto:") ? it.mailto_url : "";
          return `<div class="row-item" style="display:block"><div class="row-between"><div class="row-main"><div class="row-title">${esc(it.service_name)} · <span class="mono small muted">${esc(it.target_identifier)}</span></div><div class="row-desc">${esc(it.framework.replace("_", " "))} · Follow-up ${esc(it.follow_up_due || "—")}</div></div><div class="row-side"><select class="select-sm" data-est="${esc(it.id)}">${["drafted","sent","awaiting_reply","follow_up","removed","rejected"].map((st) => `<option value="${st}" ${it.status === st ? "selected" : ""}>${st.replace("_", " ")}</option>`).join("")}</select>${mailto ? `<a class="btn-subtle" href="${esc(mailto)}">Open mail</a>` : ""}<button type="button" class="link-btn danger" data-edel="${esc(it.id)}">Delete</button></div></div><pre class="erasure-body">${esc(it.body)}</pre></div>`;
        })
        .join("");
      wrap.querySelectorAll("[data-est]").forEach((sel) => {
        sel.addEventListener("change", async () => {
          await apiJson(`/api/erasure/requests/${encodeURIComponent(sel.dataset.est)}`, { method: "PATCH", body: JSON.stringify({ status: sel.value }) });
          toast("Updated");
        });
      });
      wrap.querySelectorAll("[data-edel]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiJson(`/api/erasure/requests/${encodeURIComponent(btn.dataset.edel)}`, { method: "DELETE" });
          loadErasureRequests();
        });
      });
    } catch {}
  }

  /* History */
  async function loadHistory(query = "") {
    try {
      const data = await apiJson(`/api/scans?q=${encodeURIComponent(query)}`);
      const scans = data.scans || [];
      const wrap = $("#history-list");
      if (!scans.length) {
        wrap.innerHTML = `<div class="row-item"><span class="muted">No scans saved yet.</span></div>`;
        return;
      }
      wrap.innerHTML = scans
        .map((s) => `<div class="row-item"><div class="row-main"><div class="row-title mono">${esc(state.maskHistoryTargets ? s.target_masked : s.target_normalized)}</div><div class="row-desc">${esc(s.target_type)} · ${s.exposure_score}/100 (${esc(s.risk_level)}) · ${s.breach_count} breach(es) · ${esc(formatDate(s.created_at))}</div></div><div class="row-side"><button type="button" class="btn-subtle" data-open="${esc(s.id)}">Open</button><button type="button" class="link-btn danger" data-del="${esc(s.id)}">Delete</button></div></div>`)
        .join("");
      wrap.querySelectorAll("[data-open]").forEach((b) => {
        b.addEventListener("click", async () => {
          const full = await apiJson(`/api/scans/${encodeURIComponent(b.dataset.open)}`);
          closeStream();
          state.activeScan = full;
          $("#nav-results").classList.remove("hidden");
          switchView("results");
          updateProgress(0, 0, false);
          renderReport(full);
        });
      });
      wrap.querySelectorAll("[data-del]").forEach((b) => {
        b.addEventListener("click", async () => {
          await apiJson(`/api/scans/${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" });
          loadHistory($("#history-search").value);
        });
      });
    } catch {}
  }

  /* Settings & Tools */
  async function loadSettings() {
    try {
      const s = await apiJson("/api/settings");
      $("#settings-key-list").innerHTML = (s.keys || [])
        .map((k) => `<div class="row-item"><div class="row-main"><div class="row-title">${esc(k.label)}</div><div class="row-desc">${esc(k.description)}</div></div><div class="row-side"><input type="password" class="input input-sm" data-key-field="${esc(k.field)}" placeholder="${k.configured ? esc(k.preview) : "Optional key"}" autocomplete="new-password" />${k.configured ? `<button type="button" class="link-btn danger" data-ck="${esc(k.field)}">Remove</button>` : `<a class="link-btn" href="${esc(safeUrl(k.url) || "#")}" target="_blank" rel="noopener noreferrer">Get</a>`}</div></div>`)
        .join("");
      $("#settings-key-list").querySelectorAll("[data-ck]").forEach((b) => {
        b.addEventListener("click", async () => {
          await apiJson("/api/settings", { method: "PUT", body: JSON.stringify({ [b.dataset.ck]: "" }) });
          toast("Removed");
          loadSettings();
          loadModules();
        });
      });
      $("#set-phone-region").value = s.default_phone_region || "IN";
      $("#set-timeout").value = s.module_timeout_seconds ?? 18;
      $("#set-cache-ttl").value = s.cache_ttl_minutes ?? 60;
      $("#set-holehe-timeout").value = s.holehe_timeout_seconds ?? 22;
      $("#set-holehe-concurrency").value = s.holehe_concurrency ?? 12;
      $("#cache-count-label").textContent = String(s.cache_entries ?? 0);
    } catch {}
  }

  async function loadCliTools() {
    try {
      const data = await apiJson("/api/tools");
      $("#tools-list").innerHTML = (data.tools || [])
        .map((t) => `<div class="row-item"><div class="row-main"><div class="row-title mono">${esc(t.name)}</div><div class="row-desc">${esc(t.purpose)}</div></div><div class="row-side"><span class="status-dot ${t.installed ? "ok" : ""}">${t.installed ? "Installed" : "Optional"}</span></div></div>`)
        .join("");
    } catch {}
  }

  /* Wire events */
  function bindEvents() {
    $("#brand-home").addEventListener("click", () => switchView("scan"));
    $$(".nav-link").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));

    $("#options-toggle").addEventListener("click", (e) => {
      const sheet = $("#options-sheet");
      const open = sheet.classList.toggle("hidden") === false;
      e.currentTarget.setAttribute("aria-expanded", String(open));
    });

    $$("#options-sheet .seg-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.mode = b.dataset.mode;
        $$("#options-sheet .seg-btn").forEach((x) => x.classList.toggle("active", x === b));
        renderSources();
        scheduleDetect();
      });
    });

    $("#target-input").addEventListener("input", scheduleDetect);
    $("#phone-region").addEventListener("change", scheduleDetect);
    $("#scan-form").addEventListener("submit", submitScan);

    $("#btn-select-all").addEventListener("click", () => {
      const ft = currentFilterType();
      state.modules.filter((m) => !ft || m.target_types.includes(ft)).forEach((m) => state.selectedModuleIds.add(m.id));
      renderSources();
    });
    $("#btn-select-recommended").addEventListener("click", () => {
      const ft = currentFilterType();
      state.modules.filter((m) => !ft || m.target_types.includes(ft)).forEach((m) => {
        if (m.auth_tier !== "free_tier_key") state.selectedModuleIds.add(m.id);
        else state.selectedModuleIds.delete(m.id);
      });
      renderSources();
    });

    $("#cancel-scan-btn").addEventListener("click", async () => {
      if (state.activeScan) await apiJson(`/api/scans/${encodeURIComponent(state.activeScan.id)}/cancel`, { method: "POST" });
    });

    $$(".seg-wide .seg-btn").forEach((t) => {
      t.addEventListener("click", () => {
        $$(".seg-wide .seg-btn").forEach((x) => x.classList.toggle("active", x === t));
        $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${t.dataset.tab}`));
      });
    });

    $("#toggle-mask-btn").addEventListener("click", () => {
      state.maskReportTarget = !state.maskReportTarget;
      if (state.activeScan) renderReport(state.activeScan);
    });
    $("#copy-target-btn").addEventListener("click", async () => {
      if (!state.activeScan) return;
      try { await navigator.clipboard.writeText(state.activeScan.target_normalized); toast("Copied"); } catch {}
    });
    $("#export-json-btn").addEventListener("click", () => state.activeScan && (window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=json`));
    $("#export-csv-btn").addEventListener("click", () => state.activeScan && (window.location.href = `/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=csv`));
    $("#export-html-btn").addEventListener("click", () => state.activeScan && window.open(`/api/scans/${encodeURIComponent(state.activeScan.id)}/export?format=html&inline=true`, "_blank", "noopener,noreferrer"));

    $("#run-audit-btn").addEventListener("click", runDomainAudit);
    $("#audit-file-input").addEventListener("change", async (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      $("#audit-file-label").textContent = f.name;
      $("#audit-textarea").value = await f.text();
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
        toast("Draft created");
        loadErasureRequests();
      } catch (err) { toast(err.message, "error"); }
    });

    let st = null;
    $("#history-search").addEventListener("input", (e) => { clearTimeout(st); st = setTimeout(() => loadHistory(e.target.value), 160); });
    $("#history-mask-toggle").addEventListener("click", (e) => {
      state.maskHistoryTargets = !state.maskHistoryTargets;
      e.target.textContent = state.maskHistoryTargets ? "Reveal" : "Mask";
      loadHistory($("#history-search").value);
    });
    $("#clear-history-btn").addEventListener("click", async (e) => {
      if (!state.confirmClearHistory) {
        state.confirmClearHistory = true;
        e.target.textContent = "Confirm";
        setTimeout(() => { state.confirmClearHistory = false; e.target.textContent = "Clear"; }, 3000);
        return;
      }
      state.confirmClearHistory = false;
      e.target.textContent = "Clear";
      await apiJson("/api/scans", { method: "DELETE" });
      loadHistory();
    });

    $("#settings-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = {
        default_phone_region: $("#set-phone-region").value,
        module_timeout_seconds: Number($("#set-timeout").value),
        cache_ttl_minutes: Number($("#set-cache-ttl").value),
        holehe_timeout_seconds: Number($("#set-holehe-timeout").value),
        holehe_concurrency: Number($("#set-holehe-concurrency").value),
      };
      $$("input[data-key-field]").forEach((i) => { if (i.value.trim()) payload[i.dataset.keyField] = i.value.trim(); });
      try {
        await apiJson("/api/settings", { method: "PUT", body: JSON.stringify(payload) });
        toast("Saved");
        loadSettings();
        loadModules();
      } catch (err) { toast(err.message, "error"); }
    });

    $("#clear-cache-btn").addEventListener("click", async () => {
      const r = await apiJson("/api/cache", { method: "DELETE" });
      toast(`Cleared ${r.cleared_entries}`);
      loadSettings();
    });

    const cta = $("#story-cta");
    if (cta) {
      cta.addEventListener("click", () => {
        window.scrollTo({ top: 0, behavior: "smooth" });
        setTimeout(() => $("#target-input").focus(), 420);
      });
    }
  }

  /* Apple-style scroll-scrubbed zoom narrative: Family -> Router -> Hacker */
  function initScrollStory() {
    const wrap = $("#story-scroll");
    const lFam = $("#sl-family"), lRtr = $("#sl-router"), lHck = $("#sl-hacker");
    const cFam = $("#sc-family"), cRtr = $("#sc-router"), cHck = $("#sc-hacker");
    if (!wrap || !lFam || !lRtr || !lHck) return;

    const imgFam = lFam.querySelector("img");
    const imgRtr = lRtr.querySelector("img");
    const imgHck = lHck.querySelector("img");
    const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    const clamp = (v) => Math.max(0, Math.min(1, v));
    const lerp = (a, b, t) => a + (b - a) * t;
    const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

    function apply(p) {
      // Beat 1: Family (0..0.42), zooms smoothly toward router on credenza (origin 73% 43%)
      const famOut = clamp((p - 0.28) / 0.14);
      const famOp = 1 - famOut;
      const famZoom = lerp(1.0, 2.05, easeInOut(clamp(p / 0.42)));
      lFam.style.opacity = famOp.toFixed(3);
      imgFam.style.transform = `scale(${famZoom.toFixed(3)})`;
      cFam.style.opacity = (clamp(1 - (p - 0.18) / 0.14)).toFixed(3);
      cFam.style.transform = `translateX(-50%) translateY(${lerp(0, -18, clamp((p - 0.18) / 0.14)).toFixed(1)}px)`;

      // Beat 2: Router macro (0.28..0.76), zooms deep into glowing amber/red LED (origin 54% 66%)
      const rtrIn = clamp((p - 0.26) / 0.14);
      const rtrOut = clamp((p - 0.62) / 0.14);
      const rtrOp = rtrIn * (1 - rtrOut);
      const rtrZoom = lerp(1.0, 2.15, easeInOut(clamp((p - 0.26) / 0.5)));
      lRtr.style.opacity = rtrOp.toFixed(3);
      imgRtr.style.transform = `scale(${rtrZoom.toFixed(3)})`;
      const cRtrOp = clamp((p - 0.34) / 0.1) * (1 - clamp((p - 0.58) / 0.1));
      cRtr.style.opacity = cRtrOp.toFixed(3);
      cRtr.style.transform = `translateX(-50%) translateY(${lerp(16, 0, clamp((p - 0.34) / 0.12)).toFixed(1)}px)`;

      // Beat 3: Hacker silhouette reveal (0.62..1.0), settles gently from 1.09 -> 1.0
      const hckIn = clamp((p - 0.60) / 0.16);
      const hckZoom = lerp(1.09, 1.0, easeInOut(clamp((p - 0.60) / 0.4)));
      lHck.style.opacity = hckIn.toFixed(3);
      imgHck.style.transform = `scale(${hckZoom.toFixed(3)})`;
      const cHckOp = clamp((p - 0.70) / 0.14);
      cHck.style.opacity = cHckOp.toFixed(3);
      cHck.style.transform = `translateX(-50%) translateY(${lerp(18, 0, cHckOp).toFixed(1)}px)`;
    }

    if (reduced) {
      apply(0.0);
      return;
    }

    let ticking = false;
    function update() {
      ticking = false;
      const rect = wrap.getBoundingClientRect();
      const total = Math.max(1, wrap.offsetHeight - window.innerHeight);
      const progress = clamp(-rect.top / total);
      apply(progress);
    }

    apply(0);
    window.addEventListener("scroll", () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    }, { passive: true });
    window.addEventListener("resize", update);
  }

  initTheme();
  bindEvents();
  initScrollStory();
  loadModules();
})();
