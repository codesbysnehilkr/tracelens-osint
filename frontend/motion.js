/* TraceLens Motion & Interactive Engine — Pure 60fps WAAPI + Canvas (zero CDN deps)
 * Inspired directly by Snehil's Portfolio v2 ("The Reel"):
 * - 13x13 dot-matrix loader rippling into "TL" monogram then scattering apart
 * - Reactive dot-field canvas with radar sweep pulses during live OSINT scans
 * - Live HUD timecode (HH:MM:SS:FF)
 * - Staggered mechanical reveals & numeric score tick-up
 * - Interactive CLI command terminal drawer (toggle with ` backtick or button)
 */
(() => {
  "use strict";

  const REDUCED = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const TL_GRID = [
    ".............",
    ".............",
    ".............",
    ".#####.#.....",
    "...#...#.....",
    "...#...#.....",
    "...#...#.....",
    "...#...#.....",
    "...#...#.....",
    "...#...#####.",
    ".............",
    ".............",
    ".............",
  ];

  function playLoader() {
    if (REDUCED || sessionStorage.getItem("tl_intro_played") === "1") return Promise.resolve();
    sessionStorage.setItem("tl_intro_played", "1");

    return new Promise((resolve) => {
      const overlay = document.createElement("div");
      overlay.className = "tl-loader";
      overlay.setAttribute("aria-hidden", "true");

      const grid = document.createElement("div");
      grid.className = "tl-loader-grid";

      const mono = [];
      const rest = [];
      const all = [];
      const N = 13;

      TL_GRID.forEach((row, r) => {
        [...row].forEach((ch, c) => {
          const dot = document.createElement("i");
          const dist = Math.hypot(r - (N - 1) / 2, c - (N - 1) / 2);
          dot.dataset.dist = dist.toFixed(2);
          grid.appendChild(dot);
          all.push(dot);
          if (ch === "#") mono.push(dot);
          else rest.push(dot);
        });
      });

      const tc = document.createElement("div");
      tc.className = "tl-loader-tc mono";
      tc.innerHTML = '<span>Initializing TraceLens</span><b id="tl-ld-pct">00%</b>';
      overlay.append(grid, tc);
      document.body.appendChild(overlay);

      const pctEl = tc.querySelector("b");
      let pct = 0;
      const start = performance.now();

      function tickPct(now) {
        const t = Math.min(1, (now - start) / 720);
        pct = Math.round((1 - Math.pow(1 - t, 2)) * 100);
        pctEl.textContent = String(pct).padStart(2, "0") + "%";
        if (t < 1) requestAnimationFrame(tickPct);
      }
      requestAnimationFrame(tickPct);

      // Phase 1: ripple dots inward -> outward
      all.forEach((dot) => {
        const d = parseFloat(dot.dataset.dist) * 42;
        dot.animate(
          [
            { transform: "scale(0)", opacity: 0 },
            { transform: "scale(1.15)", opacity: 1, offset: 0.65 },
            { transform: "scale(1)", opacity: 0.85 },
          ],
          { duration: 360, delay: d, easing: "cubic-bezier(0.2, 0.9, 0.2, 1)", fill: "forwards" }
        );
      });

      // Phase 2: lock "TL" monogram in #e8ff3a
      setTimeout(() => {
        rest.forEach((dot) => {
          dot.animate(
            [{ transform: "scale(1)", opacity: 0.85 }, { transform: "scale(0.22)", opacity: 0.14 }],
            { duration: 280, easing: "ease-out", fill: "forwards" }
          );
        });
        mono.forEach((dot, idx) => {
          dot.animate(
            [
              { transform: "scale(1)", backgroundColor: "currentColor" },
              { transform: "scale(1.22)", backgroundColor: "#e8ff3a", opacity: 1 },
            ],
            { duration: 320, delay: idx * 14, easing: "cubic-bezier(0.2, 0.9, 0.2, 1)", fill: "forwards" }
          );
        });
      }, 540);

      // Phase 3: scatter outward to reveal workbench
      const finish = () => {
        tc.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 180, fill: "forwards" });
        all.forEach((dot) => {
          const rx = (Math.random() - 0.5) * window.innerWidth * 0.95;
          const ry = (Math.random() - 0.5) * window.innerHeight * 0.95;
          const rot = (Math.random() - 0.5) * 240;
          dot.animate(
            [
              { transform: "translate(0,0) scale(1.1)", opacity: 1 },
              { transform: `translate(${rx.toFixed(0)}px, ${ry.toFixed(0)}px) rotate(${rot.toFixed(0)}deg) scale(0)`, opacity: 0 },
            ],
            { duration: 480, easing: "cubic-bezier(0.55, 0.02, 0.85, 0.45)", fill: "forwards" }
          );
        });
        overlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 420, delay: 180, easing: "ease-out", fill: "forwards" });
        setTimeout(() => {
          overlay.remove();
          resolve();
        }, 620);
      };

      const timer = setTimeout(finish, 980);
      overlay.addEventListener("click", () => {
        clearTimeout(timer);
        finish();
      }, { once: true });
    });
  }

  /* Interactive Dot-Field & Scan Radar Canvas */
  let scanActive = false;
  let pulseRings = [];

  function setScanPulse(active) {
    scanActive = Boolean(active);
    if (active) {
      pulseRings.push({ r: 10, alpha: 0.9 });
    }
  }

  function triggerPulse() {
    pulseRings.push({ r: 10, alpha: 0.85 });
  }

  function initDotCanvas() {
    const canvas = document.getElementById("bg-canvas");
    if (!canvas || REDUCED) return;
    const ctx = canvas.getContext("2d");
    let w = 0, h = 0, dpr = Math.min(window.devicePixelRatio || 1, 2);
    const mouse = { x: -9999, y: -9999 };

    function resize() {
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = Math.floor(w * dpr);
      canvas.height = Math.floor(h * dpr);
      canvas.style.width = w + "px";
      canvas.style.height = h + "px";
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", (e) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    }, { passive: true });
    window.addEventListener("pointerleave", () => { mouse.x = -9999; mouse.y = -9999; });

    let frame = 0;
    function draw() {
      ctx.clearRect(0, 0, w, h);
      const isLight = document.documentElement.dataset.theme === "light";
      const baseColor = isLight ? "rgba(15,15,15,0.12)" : "rgba(242,237,226,0.10)";
      const accentRGB = isLight ? "15,15,15" : "232,255,58";

      const gap = 36;
      const cx = w / 2;
      const cy = h / 2;

      if (scanActive && frame % 45 === 0) {
        pulseRings.push({ r: 12, alpha: 0.72 });
      }
      pulseRings = pulseRings.filter((p) => p.alpha > 0.02);
      pulseRings.forEach((p) => {
        p.r += 7.5;
        p.alpha *= 0.968;
      });

      for (let y = gap / 2; y < h; y += gap) {
        for (let x = gap / 2; x < w; x += gap) {
          const dm = Math.hypot(x - mouse.x, y - mouse.y);
          let radius = 1.0;
          let color = baseColor;
          if (dm < 170) {
            const k = 1 - dm / 170;
            radius = 1 + k * 2.1;
            color = `rgba(${accentRGB},${(0.14 + k * 0.58).toFixed(2)})`;
          } else if (pulseRings.length) {
            const dc = Math.hypot(x - cx, y - cy);
            for (const p of pulseRings) {
              const band = Math.abs(dc - p.r);
              if (band < 48) {
                const k = (1 - band / 48) * p.alpha;
                radius = Math.max(radius, 1 + k * 2.4);
                color = `rgba(${accentRGB},${(0.14 + k * 0.65).toFixed(2)})`;
              }
            }
          }
          ctx.beginPath();
          ctx.arc(x, y, radius, 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.fill();
        }
      }
      frame += 1;
      requestAnimationFrame(draw);
    }
    requestAnimationFrame(draw);
  }

  /* Live HUD Timecode (HH:MM:SS:FF at 24fps feel) */
  function initTimecode() {
    const els = document.querySelectorAll("[data-tc]");
    if (!els.length) return;
    const t0 = performance.now();
    function update() {
      const elapsed = Math.floor(performance.now() - t0);
      const totalSec = Math.floor(elapsed / 1000);
      const ff = Math.floor(((elapsed % 1000) / 1000) * 24);
      const ss = totalSec % 60;
      const mm = Math.floor(totalSec / 60) % 60;
      const hh = Math.floor(totalSec / 3600) % 24;
      const txt = [hh, mm, ss, ff].map((v) => String(v).padStart(2, "0")).join(":");
      els.forEach((el) => (el.textContent = txt));
    }
    update();
    setInterval(update, 84);
  }

  /* Crisp Eased Numeric Counter */
  function animateNumber(el, targetValue, durationMs = 640) {
    if (!el) return;
    const end = Number(targetValue) || 0;
    if (REDUCED) {
      el.textContent = String(end);
      return;
    }
    const startVal = Number(el.textContent) || 0;
    if (startVal === end) return;
    const t0 = performance.now();
    function step(now) {
      const p = Math.min(1, (now - t0) / durationMs);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(startVal + (end - startVal) * eased));
      if (p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  }

  /* Staggered reveal for cards / rows */
  function revealStagger(container, selector = ".finding-card, .mod-card, .rem-card, .erasure-card, .cap-card") {
    if (!container || REDUCED) return;
    const items = container.querySelectorAll(selector);
    items.forEach((item, idx) => {
      if (idx > 24) return;
      item.animate(
        [
          { opacity: 0, transform: "translateY(10px)" },
          { opacity: 1, transform: "translateY(0)" },
        ],
        {
          duration: 320,
          delay: idx * 24,
          easing: "cubic-bezier(0.2, 0.8, 0.2, 1)",
          fill: "backwards",
        }
      );
    });
  }

  /* Interactive CLI Terminal Drawer (inspired by Portfolio v2/terminal.ts) */
  function initTerminal(api) {
    const drawer = document.getElementById("cmd-drawer");
    const toggleBtn = document.getElementById("cmd-toggle-btn");
    const closeBtn = document.getElementById("cmd-close-btn");
    const lines = document.getElementById("tm-lines");
    const input = document.getElementById("tm-input");
    const shell = document.getElementById("tm-shell");
    if (!drawer || !input || !lines) return;

    const history = [];
    let hi = 0;

    const esc = (s) =>
      String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;");

    function print(html, cls = "") {
      const p = document.createElement("p");
      if (cls) p.className = cls;
      p.innerHTML = html;
      lines.appendChild(p);
      shell.scrollTop = shell.scrollHeight;
    }

    function openDrawer() {
      drawer.classList.add("open");
      drawer.setAttribute("aria-hidden", "false");
      setTimeout(() => input.focus(), 60);
    }

    function closeDrawer() {
      drawer.classList.remove("open");
      drawer.setAttribute("aria-hidden", "true");
    }

    function toggleDrawer() {
      if (drawer.classList.contains("open")) closeDrawer();
      else openDrawer();
    }

    const COMMANDS = {
      help: {
        desc: "list available commands",
        run: () =>
          print(
            Object.entries(COMMANDS)
              .map(([k, v]) => `<span class="tm-k">${k.padEnd(10)}</span><span class="tm-d">${esc(v.desc)}</span>`)
              .join("<br>")
          ),
      },
      scan: {
        desc: "scan <email|+91phone> (prefills target & switches to New Scan)",
        run: (args) => {
          const t = args.join(" ").trim();
          if (!t) return print("usage: <span class=\"tm-k\">scan student@college.ac.in</span> or <span class=\"tm-k\">scan +919820098200</span>", "tm-err");
          api.prefillAndFocusScan(t);
          print(`<span class="tm-ok">OK</span> Loaded <code>${esc(t)}</code> into Investigate. Tick authorization &amp; press Enter / Run.`);
        },
      },
      goto: {
        desc: "goto <scan|report|audit|erasure|history|settings|about>",
        run: ([v]) => {
          const map = { scan: "scan", report: "results", results: "results", audit: "audit", erasure: "erasure", history: "history", settings: "settings", keys: "settings", about: "about", ethics: "about" };
          if (!v || !map[v.toLowerCase()]) return print("views: scan, report, audit, erasure, history, settings, about", "tm-err");
          api.switchView(map[v.toLowerCase()]);
          print(`Switched to <span class="tm-k">${esc(v)}</span>.`);
        },
      },
      tools: {
        desc: "check installed open-source Linux/CLI OSINT binaries",
        run: async () => {
          print("Probing local binaries…", "tm-d");
          const data = await fetch("/api/tools").then((r) => r.json());
          const html = (data.tools || [])
            .map((t) => `${t.installed ? '<span class="tm-ok">[+]</span>' : '<span class="tm-d">[-]</span>'} <span class="tm-k">${esc(t.name.padEnd(12))}</span><span class="tm-d">${esc(t.installed ? t.path : "not installed")}</span>`)
            .join("<br>");
          print(html);
        },
      },
      health: {
        desc: "query backend /api/health telemetry",
        run: async () => {
          const h = await fetch("/api/health").then((r) => r.json());
          print(`<span class="tm-ok">ONLINE</span> v${esc(h.version)} · ${h.email_modules} email · ${h.phone_modules} phone · ${h.cache_entries} cached · ${h.erasure_requests} erasure drafts`);
        },
      },
      theme: {
        desc: "toggle dark obsidian / archival light mode",
        run: () => {
          api.toggleTheme();
          print(`Theme switched to <span class="tm-k">${document.documentElement.dataset.theme}</span>.`);
        },
      },
      clear: {
        desc: "clear terminal buffer",
        run: () => (lines.innerHTML = ""),
      },
      close: {
        desc: "close console drawer",
        run: () => closeDrawer(),
      },
    };

    const ALIAS = { ls: "tools", "?": "help", status: "health", open: "goto", cd: "goto", exit: "close" };

    function exec(raw) {
      const clean = raw.trim();
      if (!clean) return;
      history.push(clean);
      hi = history.length;
      print(`<span class="tm-ps">tracelens@local:~$</span> ${esc(clean)}`, "tm-echo");
      const [c0, ...args] = clean.split(/\s+/);
      const cmd = ALIAS[c0.toLowerCase()] || c0.toLowerCase();
      if (!COMMANDS[cmd]) {
        return print(`unknown command: ${esc(c0)}. Type <span class="tm-k">help</span>.`, "tm-err");
      }
      Promise.resolve(COMMANDS[cmd].run(args)).catch((e) => print(`error: ${esc(e.message)}`, "tm-err"));
    }

    print('TraceLens Console v2.0 · Type <span class="tm-k">help</span> · Press <kbd>`</kbd> or <kbd>Esc</kbd> to toggle.', "tm-d");

    input.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        exec(input.value);
        input.value = "";
      } else if (e.key === "ArrowUp" && history.length) {
        e.preventDefault();
        hi = Math.max(0, hi - 1);
        input.value = history[hi];
      } else if (e.key === "ArrowDown" && history.length) {
        e.preventDefault();
        hi = Math.min(history.length, hi + 1);
        input.value = history[hi] || "";
      } else if (e.key === "Tab") {
        const cur = input.value.trim().toLowerCase();
        const matches = Object.keys(COMMANDS).filter((k) => k.startsWith(cur));
        if (cur && matches.length === 1) {
          e.preventDefault();
          input.value = matches[0] + " ";
        }
      } else if (e.key === "Escape") {
        closeDrawer();
      }
    });

    shell.addEventListener("click", () => input.focus());
    if (toggleBtn) toggleBtn.addEventListener("click", toggleDrawer);
    if (closeBtn) closeBtn.addEventListener("click", closeDrawer);

    document.addEventListener("keydown", (e) => {
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (e.key === "`" && tag !== "input" && tag !== "textarea") {
        e.preventDefault();
        toggleDrawer();
      } else if (e.key === "Escape" && drawer.classList.contains("open")) {
        closeDrawer();
      }
    });

    drawer.querySelectorAll("[data-tm-cmd]").forEach((btn) => {
      btn.addEventListener("click", () => {
        exec(btn.dataset.tmCmd);
        input.focus();
      });
    });
  }

  window.TraceLensMotion = {
    playLoader,
    initDotCanvas,
    initTimecode,
    animateNumber,
    revealStagger,
    setScanPulse,
    triggerPulse,
    initTerminal,
  };
})();
