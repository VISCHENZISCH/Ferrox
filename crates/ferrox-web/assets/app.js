(() => {
  "use strict";

  const PAGES = {
    overview: { title: "Vue d'ensemble", sub: "Surveillance réseau en direct" },
    traffic: { title: "Trafic web", sub: "Requêtes HTTP et HTTPS vues par le proxy" },
    dns: { title: "DNS", sub: "Requêtes de noms reçues par le résolveur" },
    alerts: { title: "Alertes", sub: "Comportements suspects détectés" },
    history: { title: "Historique", sub: "Activité et alertes conservées sur disque" },
    filter: { title: "Filtrage", sub: "Listes, exceptions et types de fichiers" },
    rules: { title: "Règles", sub: "Détections personnalisées décrites en TOML" },
    settings: { title: "Paramètres", sub: "Écoute, interception, détection et journaux" },
    about: { title: "À propos", sub: "Le projet, sa feuille de route et son auteur" },
  };
  const ORDER = ["overview", "traffic", "dns", "alerts", "history", "filter", "rules", "settings", "about"];

  const KINDS = [
    ["beacon", "Balise C2"],
    ["exfiltration", "Exfiltration"],
    ["suspicious_user_agent", "User-Agent"],
    ["dns_dga", "DGA"],
    ["dns_tunnel", "Tunnel DNS"],
    ["dns_nx_storm", "NXDOMAIN"],
    ["threat_blocked", "Menace"],
    ["rule", "Règle"],
  ];
  const SEV = [
    ["low", "Faible", "var(--faint)"],
    ["medium", "Moyenne", "var(--warn)"],
    ["high", "Haute", "var(--block)"],
    ["critical", "Critique", "var(--crit)"],
  ];

  const state = {
    page: "overview",
    paused: false,
    theme: localStorage.getItem("ferrox_theme") || "dark",
    token: sessionStorage.getItem("ferrox_token") || "",
    snapshot: null,
    status: null,
    prevTotals: null,
    rateUp: 0,
    rateDown: 0,
    ratePeak: 1,
    liveRange: Number(localStorage.getItem("ferrox_range")) || 60,
    trafficFilter: { q: "", action: "all" },
    dnsFilter: { q: "", action: "all" },
    alertsFilter: { q: "", severity: "all" },
    historyRange: "24h",
    historyData: null,
    heatData: null,
    configData: null,
    rulesData: null,
    listUpdateBusy: false,
    hover: null,
    online: true,
  };

  /* ── Outils ─────────────────────────────────────────────── */
  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // Accord français : 0 et 1 au singulier.
  const plural = (n, one, many) => `${fmtNum(n)} ${Math.abs(n) >= 2 ? many : one}`;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const sum = (arr, f) => arr.reduce((a, x) => a + Number(f(x) || 0), 0);

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} o`;
    if (n < 1048576) return `${(n / 1024).toFixed(1).replace(".", ",")} Ko`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1).replace(".", ",")} Mo`;
    return `${(n / 1073741824).toFixed(2).replace(".", ",")} Go`;
  }
  const fmtNum = (n) => Number(n || 0).toLocaleString("fr-FR");
  function fmtCompact(n) {
    const v = Number(n || 0);
    if (v >= 1e6) return `${(v / 1e6).toFixed(2).replace(".", ",")} M`;
    if (v >= 1e4) return `${(v / 1e3).toFixed(1).replace(".", ",")} k`;
    return fmtNum(v);
  }
  const pct = (a, b) => (b > 0 ? (a / b) * 100 : 0);
  const fmtPct = (v) => `${v >= 10 || v === 0 ? Math.round(v) : v.toFixed(1).replace(".", ",")} %`;

  function fmtClock(s) {
    const sec = Math.max(0, Math.floor(Number(s || 0)));
    const d = Math.floor(sec / 86400), p2 = (v) => String(v).padStart(2, "0");
    const hms = `${p2(Math.floor((sec % 86400) / 3600))}:${p2(Math.floor((sec % 3600) / 60))}:${p2(sec % 60)}`;
    return d > 0 ? `${d} j ${hms}` : hms;
  }
  function fmtUptime(s) {
    const sec = Number(s || 0);
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d} j ${h} h`;
    if (h > 0) return `${h} h ${String(m).padStart(2, "0")}`;
    return `${m} min ${String(sec % 60).padStart(2, "0")}`;
  }
  const fmtTime = (ms) => (ms ? new Date(ms).toLocaleTimeString("fr-FR", { hour12: false }) : "—");
  const fmtDateTime = (ms) =>
    ms ? new Date(ms).toLocaleString("fr-FR", { hour12: false, day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "—";
  const hhmmss = (sec) => new Date(sec * 1000).toLocaleTimeString("fr-FR", { hour12: false });
  const hhmm = (sec) => new Date(sec * 1000).toLocaleTimeString("fr-FR", { hour12: false, hour: "2-digit", minute: "2-digit" });

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.innerHTML = `<span class="ico ico-sm" style="--m:url(/assets/icons/${kind === "err" ? "alert" : "check"}.svg)"></span>${esc(msg)}`;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    const res = await fetch(path, { ...opts, headers });
    if (res.status === 401) {
      $("auth-modal").classList.remove("hidden");
      throw new Error("Authentification requise");
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) throw new Error((data && data.error) || `Erreur HTTP ${res.status}`);
    return data;
  }

  function applyIcons(root = document) {
    root.querySelectorAll("[data-ico]").forEach((el) => {
      el.style.setProperty("--m", `url(/assets/icons/${el.getAttribute("data-ico")}.svg)`);
    });
  }
  const ico = (name, cls = "") => `<span class="ico ${cls}" data-ico="${name}"></span>`;
  const KPI_ICO = { requests: "traffic", dns: "dns", bytes: "pulse", bytes_down: "pulse", alerts: "alert" };

  function downloadBlob(filename, mime, content) {
    const url = URL.createObjectURL(new Blob([content], { type: mime }));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportData(kind, format) {
    const s = state.snapshot;
    if (!s) return;
    const rows = kind === "traffic" ? s.recent_http : kind === "dns" ? s.recent_dns : s.alerts;
    if (format === "json") return downloadBlob(`ferrox-${kind}.json`, "application/json", JSON.stringify(rows, null, 2));
    if (!rows || !rows.length) return toast("Aucune donnée à exporter", "err");
    const keys = Object.keys(rows[0]);
    const csv = [keys.join(","), ...rows.map((r) => keys.map((k) => JSON.stringify(r[k] ?? "")).join(","))].join("\n");
    downloadBlob(`ferrox-${kind}.csv`, "text/csv;charset=utf-8", csv);
  }

  const actionBadge = (a) => (a === "block" ? `<span class="badge danger">Bloqué</span>` : `<span class="badge ok">Autorisé</span>`);
  function severityBadge(sev) {
    const m = { low: ["Faible", "muted"], medium: ["Moyenne", "warn"], high: ["Haute", "danger"], critical: ["Critique", "crit"] };
    const [l, c] = m[sev] || [sev, "muted"];
    return `<span class="badge ${c}">${esc(l)}</span>`;
  }
  function schemeBadge(s) {
    if (s === "https") return `<span class="badge inspect plain">HTTPS</span>`;
    if (s === "tunnel") return `<span class="badge muted plain">TUNNEL</span>`;
    return `<span class="badge muted plain">HTTP</span>`;
  }
  const KIND_COLORS = {
    beacon: "#F6465D", exfiltration: "#FF8A3D", suspicious_user_agent: "#A78BFA",
    dns_dga: "#60A5FA", dns_tunnel: "#22D3EE", dns_nx_storm: "#FF4FB8",
    threat_blocked: "#FBBF24", rule: "#2EBD85",
  };
  const kindLabel = (k) => (KINDS.find(([id]) => id === k) || [k, k])[1];
  const kindColor = (k, i = 0) => KIND_COLORS[k] || ["#A78BFA", "#60A5FA", "#22D3EE", "#FBBF24", "#2EBD85", "#FF8A3D", "#F6465D", "#FF4FB8"][i % 8];

  /* ── Graphiques ─────────────────────────────────────────── */
  const charts = {};

  // Taille réelle (px) de chaque zone de tracé, mesurée après le rendu : les graphiques
  // sont dessinés au pixel près au lieu d'être étirés, d'où des barres et des aires nettes.
  const plotSize = {};

  // Courbe lissée (Catmull-Rom → Bézier), points de contrôle bornés à la hauteur du tracé.
  function smooth(pts, H = 100) {
    if (!pts.length) return "";
    const f = (v) => v.toFixed(2);
    let d = `M${f(pts[0][0])},${f(pts[0][1])}`;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(0, i - 1)], p1 = pts[i], p2 = pts[i + 1], p3 = pts[Math.min(pts.length - 1, i + 2)];
      const t = 0.18;
      const c1x = p1[0] + (p2[0] - p0[0]) * t, c1y = p1[1] + (p2[1] - p0[1]) * t;
      const c2x = p2[0] - (p3[0] - p1[0]) * t, c2y = p2[1] - (p3[1] - p1[1]) * t;
      d += ` C${f(c1x)},${f(clamp(c1y, 0, H))} ${f(c2x)},${f(clamp(c2y, 0, H))} ${f(p2[0])},${f(p2[1])}`;
    }
    return d;
  }

  // Rectangle aux coins supérieurs arrondis (sommet d'une barre).
  function topRounded(x, y, w, h, r) {
    r = Math.min(r, w / 2, h);
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  function niceMax(v) {
    if (v <= 4) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
  }

  /**
   * Graphique temporel : aires lissées ("area") ou barres empilées ("bars").
   * opts : { id, points, series:[{key,color,fill,dash,width,fillOpacity}], type, height, xLabel(p), yFmt(v), tip, fill }
   */
  function timeChart(opts) {
    const { id, points = [], series, type = "area", height = 260, xLabel, yFmt = fmtCompact, yFmt2 = fmtCompact, axis = true, fill = false } = opts;
    const hstyle = fill ? `min-height:${height}px;flex:1` : `height:${height}px`;
    const n = points.length;
    if (n < 2) {
      charts[id] = null;
      return `<div class="chart" style="${hstyle}"><div class="chart-empty">En attente de données…</div></div>`;
    }
    const stacked = type === "bars";
    const vals = (p, s) => Number(p[s.key] || 0);
    const leftSeries = series.filter((s) => s.axis !== 2);
    const rightSeries = series.filter((s) => s.axis === 2);
    const hasRight = rightSeries.length > 0;
    const rawMax = stacked
      ? Math.max(...points.map((p) => sum(series, (s) => vals(p, s))))
      : Math.max(...points.flatMap((p) => leftSeries.map((s) => vals(p, s))), ...(opts.focus ? points.map((p) => Number(p[opts.focus.barKey] || 0)) : [0]));
    const max = niceMax(Math.max(1, rawMax * (opts.focus ? 1.45 : 1.08)));
    const max2 = niceMax(Math.max(1, (hasRight ? Math.max(...points.flatMap((p) => rightSeries.map((s) => vals(p, s)))) : 0) * 1.08));
    const left = axis ? 46 : 0, bottom = axis ? 26 : 0, top = axis ? 8 : 2;
    const rightPad = axis && hasRight ? 54 : 0;
    const sz = plotSize[id];
    const W = sz ? sz[0] : 1000, H = sz ? sz[1] : Math.max(40, height - top - bottom);
    const X = (i) => (stacked ? ((i + 0.5) / n) * W : (i / (n - 1)) * W);
    const Y = (v) => H - (v / max) * H;
    const Y2 = (v) => H - (v / max2) * H;
    const px = (v) => Math.round(v) + 0.5; // lignes de 1 px alignées sur la grille de pixels

    let body = "";
    const grid = [0, 0.25, 0.5, 0.75, 1];
    body += grid.map((g) => `<line x1="0" x2="${W}" y1="${px(H - g * H - (g === 0 ? 1 : 0))}" y2="${px(H - g * H - (g === 0 ? 1 : 0))}" stroke="var(--grid)" shape-rendering="crispEdges" ${g === 0 ? "" : 'stroke-dasharray="2 4"'}/>`).join("");

    const defs = [];
    const coords = {};
    if (stacked) {
      const slot = W / n;
      const bw = Math.max(2, Math.min(56, Math.round(slot * (opts.barRatio || 0.62))));
      const r = Math.min(4, bw / 2.5);
      const base = new Array(n).fill(0);
      const tops = new Array(n).fill(-1);
      series.forEach((s, k) => points.forEach((p, i) => { if (vals(p, s) > 0) tops[i] = k; }));
      // Repères discrets quand une seconde est vide : l'histogramme garde son rythme.
      body += `<g fill="var(--grid)">${points.map((p, i) => tops[i] < 0 ? `<rect x="${Math.round(X(i) - bw / 2)}" y="${H - 3}" width="${bw}" height="2" rx="1"/>` : "").join("")}</g>`;
      series.forEach((s, k) => {
        body += `<g fill="${s.color}">`;
        points.forEach((p, i) => {
          const v = vals(p, s);
          if (v <= 0) return;
          const y1 = Math.round(Y(base[i] + v)), y0 = Math.round(Y(base[i]));
          base[i] += v;
          const x = Math.round(X(i) - bw / 2), h = Math.max(2, y0 - y1);
          body += tops[i] === k
            ? `<path d="${topRounded(x, y0 - h, bw, h, r)}"/>`
            : `<rect x="${x}" y="${y0 - h}" width="${bw}" height="${h}"/>`;
        });
        body += `</g>`;
      });
    } else {
      const fo = opts.focus;
      let focusLines = null;
      if (fo) {
        // Barres fines du total, période de pointe en orange, aire nette par-dessus.
        const slot = W / Math.max(1, n - 1);
        const bw = clamp(Math.round(slot * 0.34), 2, 6);
        const [f0, f1] = fo.range;
        const x0 = clamp(Math.round(X(f0) - slot / 2), 0, W), x1 = clamp(Math.round(X(f1) + slot / 2), 0, W);
        body += `<rect x="${x0}" y="0" width="${x1 - x0}" height="${H}" fill="var(--focus)" fill-opacity="0.06"/>`;
        let bars = "", hot = "";
        points.forEach((p, i) => {
          const v = Number(p[fo.barKey] || 0);
          const h = Math.max(2, H - Math.round(Y(v)));
          const r = `<path d="${topRounded(Math.round(X(i) - bw / 2), H - h, bw, h, bw / 2)}"/>`;
          if (i >= f0 && i <= f1) hot += r; else bars += r;
        });
        body += `<g fill="${fo.barColor}" fill-opacity="0.26">${bars}</g><g fill="var(--focus)">${hot}</g>`;
        fo.marks.forEach((i) => {
          const x = Math.round(X(i)), y = Math.round(Y(Number(points[i][fo.barKey] || 0)));
          body += `<path d="M${x - 5},${y - 10} L${x + 5},${y - 10} L${x},${y - 3} Z" fill="var(--focus)"/>`;
        });
        focusLines = [x0, x1];
      }
      series.forEach((s, k) => {
        const yf = s.axis === 2 ? Y2 : Y;
        const pts = points.map((p, i) => [X(i), yf(vals(p, s))]);
        coords[s.key] = pts;
        const line = smooth(pts, H);
        if (s.fill !== false) {
          const gid = `g-${id}-${k}`;
          const o = s.fillOpacity ?? 0.26;
          const stops = s.fillStyle === "glow"
            ? `<stop offset="0" stop-color="${s.color}" stop-opacity="${Math.min(0.95, o * 1.6).toFixed(3)}"/><stop offset="0.5" stop-color="${s.color}" stop-opacity="${(o * 0.55).toFixed(3)}"/><stop offset="1" stop-color="${s.color}" stop-opacity="0.02"/>`
            : s.fillStyle === "solid"
            ? `<stop offset="0" stop-color="${s.color}" stop-opacity="${(o * 1.05).toFixed(3)}"/><stop offset="1" stop-color="${s.color}" stop-opacity="${(o * 0.5).toFixed(3)}"/>`
            : `<stop offset="0" stop-color="${s.color}" stop-opacity="${o}"/><stop offset="0.6" stop-color="${s.color}" stop-opacity="${(o * 0.35).toFixed(3)}"/><stop offset="1" stop-color="${s.color}" stop-opacity="0"/>`;
          defs.push(`<linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">${stops}</linearGradient>`);
          body += `<path d="${line} L${W},${H} L0,${H} Z" fill="url(#${gid})"/>`;
          if (focusLines) {
            // Dans la période de pointe, l'aire devient pleine.
            defs.push(`<clipPath id="c-${gid}"><rect x="${focusLines[0]}" y="0" width="${focusLines[1] - focusLines[0]}" height="${H}"/></clipPath>`);
            defs.push(`<linearGradient id="${gid}-f" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${s.color}" stop-opacity="0.95"/><stop offset="1" stop-color="${s.color}" stop-opacity="0.45"/></linearGradient>`);
            body += `<path d="${line} L${W},${H} L0,${H} Z" fill="url(#${gid}-f)" clip-path="url(#c-${gid})"/>`;
          }
        }
        body += `<path d="${line}" fill="none" stroke="${s.color}" stroke-width="${s.width || 2}" stroke-linejoin="round" stroke-linecap="round" ${s.dash ? 'stroke-dasharray="5 4"' : ""}/>`;
      });
      if (focusLines) body += focusLines.filter((x) => x > 0 && x < W).map((x) => `<line x1="${px(x)}" x2="${px(x)}" y1="0" y2="${H}" stroke="var(--focus-edge)" stroke-width="1.5" shape-rendering="crispEdges"/>`).join("");
    }
    body += `<line class="xh" id="xh-${id}" x1="0" x2="0" y1="0" y2="${H}" stroke="var(--muted)" stroke-dasharray="3 4" shape-rendering="crispEdges"/>`;
    if (stacked) body += `<rect class="xh" id="xb-${id}" x="0" y="0" width="${(W / n).toFixed(2)}" height="${H}" rx="5" fill="var(--text)" fill-opacity="0.05"/>`;

    let yl = "", yr = "", xl = "";
    if (axis) {
      yl = grid.map((g) => `<span style="position:absolute;left:0;width:${left - 12}px;text-align:right;top:calc(${top}px + (100% - ${top + bottom}px) * ${1 - g} - 7px)">${esc(yFmt(max * g))}</span>`).join("");
      if (hasRight) yr = grid.map((g) => `<span style="position:absolute;right:0;width:${rightPad - 10}px;text-align:left;top:calc(${top}px + (100% - ${top + bottom}px) * ${1 - g} - 7px);color:${rightSeries[0].color}">${esc(yFmt2(max2 * g))}</span>`).join("");
      const ticks = Math.min(stacked ? 5 : 7, n);
      for (let t = 0; t < ticks; t++) {
        const i = Math.round((t / (ticks - 1)) * (n - 1));
        const xp = X(i) / W;
        const align = t === 0 ? "translateX(0)" : t === ticks - 1 ? "translateX(-100%)" : "translateX(-50%)";
        xl += `<span style="position:absolute;bottom:0;left:calc(${left}px + (100% - ${left + rightPad}px) * ${xp});transform:${align};white-space:nowrap">${esc(xLabel ? xLabel(points[i], i) : i)}</span>`;
      }
    }
    const marks = opts.focus && sz ? (() => {
      const m = opts.focus.marks;
      const top = (i) => Y(Number(points[i][opts.focus.barKey] || 0)) - 14;
      // L'étiquette s'ouvre vers l'intérieur du graphique ; deux repères proches s'empilent.
      const close = m.length === 2 && X(m[1]) - X(m[0]) < 260;
      const row = close ? Math.max(78, Math.min(...m.map(top))) : 0;
      return m.map((i, j) => {
        const xp = X(i);
        const shift = xp > W / 2 ? "calc(-100% + 12px)" : "-12px";
        const y = close ? row - (j === 0 ? 44 : 0) : Math.max(34, top(i));
        return `<div class="focus-tag" style="left:${xp.toFixed(1)}px;top:${y.toFixed(1)}px;transform:translate(${shift},-100%)">${opts.focus.label(points[i])}</div>`;
      }).join("");
    })() : "";
    const dots = stacked ? "" : series.map((s) => `<span class="xh xh-dot" data-k="${s.key}" style="position:absolute;width:11px;height:11px;margin:-5.5px 0 0 -5.5px;border-radius:50%;background:var(--panel);border:2.5px solid ${s.color};box-shadow:0 0 0 4px color-mix(in srgb, ${s.color} 22%, transparent)"></span>`).join("");

    charts[id] = { n, points, series, coords, max, stacked, tip: opts.tip, W, H };
    return `
      <div class="chart" data-chart="${id}" style="${hstyle}">
        <div class="axis-y" style="position:absolute;inset:0;font-size:11.5px;color:var(--faint);pointer-events:none">${yl}</div>
        ${hasRight ? `<div style="position:absolute;inset:0;font-size:11.5px;pointer-events:none">${yr}</div>` : ""}
        <div class="plot" style="position:absolute;left:${left}px;right:${rightPad}px;top:${top}px;bottom:${bottom}px">
          <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><defs>${defs.join("")}</defs>${body}</svg>
          ${dots}${marks}
        </div>
        <div style="position:absolute;inset:0;font-size:11.5px;color:var(--faint);pointer-events:none">${xl}</div>
      </div>`;
  }

  // Après chaque rendu : mesure les zones de tracé ; si une taille a changé (premier
  // affichage, fenêtre redimensionnée), redessine une fois au pixel près.
  let remeasure = false;
  function measureCharts() {
    let changed = false;
    document.querySelectorAll(".chart[data-chart] .plot").forEach((plot) => {
      const id = plot.parentElement.dataset.chart;
      const w = Math.round(plot.clientWidth), h = Math.round(plot.clientHeight);
      if (!w || !h) return;
      const old = plotSize[id];
      if (!old || old[0] !== w || old[1] !== h) { plotSize[id] = [w, h]; changed = true; }
    });
    if (changed && !remeasure) {
      remeasure = true;
      requestAnimationFrame(() => { render(); remeasure = false; });
    }
  }

  function hoverChart(el, idx, cx, cy) {
    const id = el.dataset.chart;
    const c = charts[id];
    if (!c) return;
    idx = clamp(idx, 0, c.n - 1);
    el.classList.add("hovering");
    const x = c.stacked ? ((idx + 0.5) / c.n) * c.W : (idx / (c.n - 1)) * c.W;
    const xh = el.querySelector(`#xh-${id}`);
    if (xh) { xh.setAttribute("x1", x); xh.setAttribute("x2", x); }
    const xb = el.querySelector(`#xb-${id}`);
    if (xb) xb.setAttribute("x", (idx / c.n) * c.W);
    el.querySelectorAll(".xh-dot").forEach((d) => {
      const pts = c.coords[d.dataset.k];
      if (!pts) return;
      d.style.left = `${(pts[idx][0] / c.W) * 100}%`;
      d.style.top = `${(pts[idx][1] / c.H) * 100}%`;
    });
    const tip = $("tip");
    if (c.tip) {
      tip.innerHTML = c.tip(c.points[idx], idx, c.points);
      tip.classList.remove("hidden");
      const w = tip.offsetWidth;
      const flip = cx + w + 30 > window.innerWidth;
      tip.style.left = `${flip ? cx - w - 28 : cx}px`;
      tip.style.top = `${clamp(cy, 70, window.innerHeight - 70)}px`;
    }
    state.hover = { id, idx, cx, cy };
  }

  function clearHover() {
    state.hover = null;
    $("tip").classList.add("hidden");
    document.querySelectorAll(".chart.hovering").forEach((e) => e.classList.remove("hovering"));
  }

  function bindCharts() {
    document.querySelectorAll(".chart[data-chart]").forEach((el) => {
      const plot = el.querySelector(".plot");
      if (!plot) return;
      const at = (e) => {
        const c = charts[el.dataset.chart];
        if (!c) return;
        const r = plot.getBoundingClientRect();
        const f = clamp((e.clientX - r.left) / r.width, 0, 1);
        const idx = c.stacked ? Math.floor(f * c.n) : Math.round(f * (c.n - 1));
        hoverChart(el, idx, e.clientX, e.clientY);
      };
      plot.addEventListener("mousemove", at);
      plot.addEventListener("mouseleave", clearHover);
    });
    if (state.hover) {
      const el = document.querySelector(`.chart[data-chart="${state.hover.id}"]`);
      if (el) hoverChart(el, state.hover.idx, state.hover.cx, state.hover.cy);
      else clearHover();
    }
  }

  function tipHtml(title, big, rows, delta) {
    return `
      <div class="tip-t">${esc(title)}</div>
      ${big != null ? `<div class="tip-big">${esc(big)}</div>` : ""}
      ${delta != null ? `<div class="tip-delta ${delta >= 0 ? "up" : "down"}">${delta >= 0 ? "+" : ""}${delta.toFixed(1).replace(".", ",")} % vs point précédent</div>` : ""}
      ${rows.map(([c, l, v]) => `<div class="tip-row"><span><i style="background:${c}"></i>${esc(l)}</span><b>${esc(v)}</b></div>`).join("")}`;
  }

  // Mini-histogramme des dernières mesures : barres HTML alignées sur les pixels.
  // Mini-courbe lissée (aire remplie) pour la tendance récente d'une carte.
  let sparkSeq = 0;
  function miniBars(points, key, color, count = 32) {
    const vals = (points || []).slice(-count).map((p) => Number(p[key] || 0));
    if (vals.length < 2 || Math.max(...vals) <= 0) return `<div class="mini spark empty"></div>`;
    const W = 120, H = 46, max = Math.max(1, ...vals);
    const pts = vals.map((v, i) => [(i / (vals.length - 1)) * W, H - (v / max) * (H - 5) - 3]);
    const line = smooth(pts, H);
    const gid = `sp${++sparkSeq}`;
    return `<div class="mini spark">
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
        <defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${color}" stop-opacity="0.5"/><stop offset="1" stop-color="${color}" stop-opacity="0.02"/></linearGradient></defs>
        <path d="${line} L${W},${H} L0,${H} Z" fill="url(#${gid})"/>
        <path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" vector-effect="non-scaling-stroke" stroke-linejoin="round" stroke-linecap="round"/>
      </svg></div>`;
  }

  // Cartes d'indicateurs : icône et libellé, valeur, contexte, tendance récente.
  // Jauge en 10 segments pour les indicateurs sans série temporelle (taux, parts).
  function miniMeter(value, color) {
    const lit = value > 0 ? Math.max(1, Math.round(clamp(value, 0, 100) / 10)) : 0;
    return `<div class="mini meter" style="--c:${color}">${Array.from({ length: 10 }, (_, i) => `<i class="${i < lit ? "" : "z"}${i === lit - 1 ? " last" : ""}" style="height:${i < lit ? 40 + i * 6 : 0}%"></i>`).join("")}</div>`;
  }

  // Cartes d'indicateurs : icône et libellé, valeur, contexte, tendance récente.
  // Entrée : [libellé, contexte, valeur, teinte, clé de série, icône?, jauge 0..100?]
  function kpiCards(list, points) {
    return `<div class="kpis">${list.map(([l, sub, v, tone, key, icon, meter]) => {
      const c = !tone || tone === "var(--text)" ? "var(--muted)" : tone;
      return `
      <section class="kpi" style="--tone:${tone || "var(--text)"}">
        <div class="kpi-head">${ico(icon || KPI_ICO[key] || "chart", "kpi-ico")}<span class="kpi-lbl">${esc(l)}</span></div>
        <div class="kpi-body">
          <div class="kpi-main"><div class="kpi-val num">${esc(v)}</div><div class="kpi-sub">${esc(sub)}</div></div>
          ${meter != null ? miniMeter(meter, c) : miniBars(points, key, c)}
        </div>
      </section>`;
    }).join("")}</div>`;
  }

  // Diagramme circulaire (donut) : une part par catégorie, trou au centre avec le total.
  // entries = [[clé, valeur, libellé, couleur], ...]
  function donutChart(entries, centerLabel) {
    const items = entries.filter((e) => e[1] > 0);
    const total = sum(entries, (e) => e[1]);
    const cx = 100, cy = 100, R = 72, W = 28, T0 = -Math.PI / 2, TAU = Math.PI * 2;
    const pt = (a) => `${(cx + R * Math.cos(a)).toFixed(3)},${(cy + R * Math.sin(a)).toFixed(3)}`;
    const arc = (a0, a1) => `M${pt(a0)} A${R},${R} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${pt(a1)}`;
    let g = `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="var(--ring-track)" stroke-width="${W}"/>`;
    if (total > 0 && items.length === 1) {
      g += `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="${items[0][3]}" stroke-width="${W}"/>`;
    } else if (total > 0) {
      const gap = 0.045;
      let a = T0;
      items.forEach((e) => {
        const span = (e[1] / total) * TAU;
        if (span - gap > 0.01) g += `<path d="${arc(a + gap / 2, a + span - gap / 2)}" fill="none" stroke="${e[3]}" stroke-width="${W}"/>`;
        a += span;
      });
    }
    const legend = entries.map((e) => {
      const on = e[1] > 0;
      return `<div class="donut-leg ${on ? "" : "off"}">
        <span class="donut-dot" style="background:${on ? e[3] : "var(--ring-track)"}"></span>
        <span class="donut-leg-l">${esc(e[2])}</span>
        <span class="donut-leg-v num">${fmtNum(e[1])}</span>
        <span class="donut-leg-p">${total ? fmtPct(pct(e[1], total)) : "—"}</span>
      </div>`;
    }).join("");
    return `<div class="donut-wrap">
      <div class="donut">
        <svg viewBox="0 0 200 200" shape-rendering="geometricPrecision">${g}</svg>
        <div class="donut-center"><div class="donut-total num">${fmtNum(total)}</div><div class="donut-sub">${esc(centerLabel)}</div></div>
      </div>
      <div class="donut-legend">${legend}</div>
    </div>`;
  }

  // Jauge annulaire : couronne fine segmentée à l'extérieur, arc épais hachuré à
  // l'intérieur, valeur et étiquette en pastille au centre.
  let ringSeq = 0;
  function scoreRing({ value, color, center, label, parts, size = "" }) {
    const id = `hx${++ringSeq}`, cx = 100, cy = 100;
    const f = clamp(value / 100, 0, 1);
    const pt = (r, a) => `${(cx + r * Math.cos(a)).toFixed(3)},${(cy + r * Math.sin(a)).toFixed(3)}`;
    const arc = (r, a0, a1) => `M${pt(r, a0)} A${r},${r} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${pt(r, a1)}`;
    const T0 = -Math.PI / 2, TAU = Math.PI * 2;
    const segs = (parts || [{ v: f, color }, { v: 1 - f, color: "var(--ring-track)" }]).filter((p) => p.v > 0);
    const tot = sum(segs, (p) => p.v);
    let outer = "";
    if (!tot) outer = `<circle cx="${cx}" cy="${cy}" r="93" fill="none" stroke="var(--ring-track)" stroke-width="6"/>`;
    else if (segs.length === 1) outer = `<circle cx="${cx}" cy="${cy}" r="93" fill="none" stroke="${segs[0].color}" stroke-width="6"/>`;
    else {
      const gap = 0.075;
      let a = T0;
      segs.forEach((p) => {
        const span = (p.v / tot) * TAU;
        if (span - gap > 0.02) outer += `<path d="${arc(93, a + gap / 2, a + span - gap / 2)}" fill="none" stroke="${p.color}" stroke-width="6" stroke-linecap="round"/>`;
        a += span;
      });
    }
    const R = 70, W = 22;
    let inner = `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="var(--ring-track)" stroke-width="${W}"/>`;
    if (f >= 0.999) inner += `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="${color}" stroke-width="${W}"/><circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="url(#${id})" stroke-width="${W}"/>`;
    else if (f > 0) {
      const d = arc(R, T0, T0 + Math.max(0.03, f * TAU));
      inner += `<path d="${d}" fill="none" stroke="${color}" stroke-width="${W}"/><path d="${d}" fill="none" stroke="url(#${id})" stroke-width="${W}"/>`;
    }
    return `
      <div class="sring ${size}" style="--c:${color}">
        <svg viewBox="0 0 200 200" shape-rendering="geometricPrecision">
          <defs><pattern id="${id}" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="2.4" height="7" fill="#fff" fill-opacity="0.22"/></pattern></defs>
          ${outer}${inner}
        </svg>
        <div class="sring-center"><div class="sring-val num">${esc(center)}</div>${size ? "" : `<div class="sring-pill">${esc(label)}</div>`}</div>
      </div>${size ? `<div class="sring-pill" style="--c:${color}">${esc(label)}</div>` : ""}`;
  }

  function radar(axes, layers) {
    const cx = 150, cy = 150, R = 104, n = axes.length;
    const pt = (i, f) => {
      const a = -Math.PI / 2 + (i / n) * Math.PI * 2;
      return [cx + Math.cos(a) * R * f, cy + Math.sin(a) * R * f];
    };
    let g = "";
    [0.25, 0.5, 0.75, 1].forEach((f) => {
      g += `<polygon points="${axes.map((_, i) => pt(i, f).join(",")).join(" ")}" fill="none" stroke="var(--grid)" stroke-width="1"/>`;
    });
    axes.forEach((a, i) => {
      const [x, y] = pt(i, 1);
      g += `<line x1="${cx}" y1="${cy}" x2="${x}" y2="${y}" stroke="var(--grid)"/>`;
      const [lx, ly] = pt(i, 1.2);
      const anchor = Math.abs(lx - cx) < 8 ? "middle" : lx > cx ? "start" : "end";
      g += `<text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" text-anchor="${anchor}">${esc(a)}</text>`;
    });
    layers.forEach(({ values, color }) => {
      const p = values.map((v, i) => pt(i, Math.max(0.03, v)).map((c) => c.toFixed(1)).join(",")).join(" ");
      g += `<polygon points="${p}" fill="${color}" fill-opacity="0.2" stroke="${color}" stroke-width="1.6" stroke-linejoin="round"/>`;
      values.forEach((v, i) => {
        if (v <= 0) return;
        const [x, y] = pt(i, v);
        g += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.6" fill="${color}"/>`;
      });
    });
    return `<div class="radar"><svg viewBox="0 0 300 300">${g}</svg></div>`;
  }

  /* ── Vue d'ensemble ─────────────────────────────────────── */
  const listener = (prefix) => (state.status?.listeners || []).find(([k]) => k.toLowerCase().startsWith(prefix.toLowerCase()))?.[1];

  function services() {
    const st = state.status || {};
    const proxy = listener("proxy"), dns = listener("dns"), api = listener("api");
    const items = [
      ["Proxy", "server", "#6366F1", proxy ? "ok" : "off", proxy || "désactivé", "settings"],
      ["DNS", "dns", "#3B82F6", dns ? "ok" : "off", dns || "désactivé", "settings"],
      ["Interception TLS", "shield", "#10B981", st.mitm ? "ok" : "off", st.mitm ? `déchiffrement actif${st.ca_days_left != null ? ` · CA ${st.ca_days_left} j` : ""}` : "tunnel seulement", "settings"],
      ["Listes de blocage", "list", "#F59E0B", (st.filter_domains || 0) > 0 ? ((st.filter_errors || []).length ? "warn" : "ok") : "off", plural(st.filter_domains || 0, "domaine", "domaines"), "filter"],
      ["Règles de détection", "rules", "#06B6D4", st.rules_error ? "danger" : st.rules_loaded ? "ok" : "off", st.rules_error ? "erreur de syntaxe" : plural(st.rules_loaded || 0, "active", "actives"), "rules"],
      ["API et métriques", "chart", "#A855F7", api ? "ok" : "off", api || "désactivée", "settings"],
    ];
    return `<div class="svc-row">${items.map(([name, icon, hue, dot, val, to]) => `
      <button class="svc ${dot === "off" ? "off" : ""}" style="--hue:${hue}" data-jump="${to}" title="${esc(name)} : ${esc(val)}">
        <span class="svc-ico">${ico(icon)}</span>
        <span class="svc-txt"><span class="svc-name">${esc(name)}</span>
          <span class="svc-val"><span class="dot ${dot}"></span><span class="mono" style="overflow:hidden;text-overflow:ellipsis">${esc(val)}</span></span></span>
      </button>`).join("")}</div>`;
  }

  function renderOverview() {
    const s = state.snapshot;
    if (!s) return `<div class="loading">Chargement des métriques…</div>`;
    const t = s.totals;
    const series = (s.series || []).map((p) => ({ ...p, bytes: (p.bytes_up || 0) + (p.bytes_down || 0) }));
    const recent = s.recent_http || [];
    const sev = s.alerts_by_severity || [0, 0, 0, 0];
    const hot = sev[2] + sev[3];

    const kpis = [
      ["Requêtes web", `${plural(t.blocked, "bloquée", "bloquées")} · ${plural(t.active_connections, "active", "actives")}`, fmtCompact(t.requests), "var(--s1)", "requests"],
      ["Requêtes DNS", `${fmtPct(pct(t.dns_cached, t.dns_queries))} servies du cache`, fmtCompact(t.dns_queries), "var(--s2)", "dns"],
      ["Débit réel", `↑ ${fmtBytes(state.rateUp)}/s · total ${fmtBytes(t.bytes_up + t.bytes_down)}`, `${fmtBytes(state.rateDown)}/s`, "var(--text)", "bytes"],
      ["Alertes", hot ? `${fmtNum(hot)} ${hot > 1 ? "hautes ou critiques" : "haute ou critique"}` : "aucune alerte grave", fmtNum(t.alerts), t.alerts ? "var(--block)" : "var(--text)", "alerts"],
    ];

    // Radar : nombre d'alertes et de clients distincts par type
    const byKind = Object.fromEntries((s.alerts_by_kind || []).map(([k, v]) => [k, v]));
    const kindMax = Math.max(1, ...KINDS.map(([k]) => byKind[k] || 0));
    const clientsByKind = {};
    (s.alerts || []).forEach((a) => { (clientsByKind[a.kind] ||= new Set()).add(a.client); });
    const clientMax = Math.max(1, ...KINDS.map(([k]) => clientsByKind[k]?.size || 0));

    // Anneaux
    const blockRate = pct(t.blocked, t.requests);
    const cacheRate = pct(t.dns_cached, t.dns_queries);
    const inspected = recent.filter((r) => r.scheme === "https").length;
    const inspRate = pct(inspected, recent.length);

    // Gravité
    const risk = t.alerts ? ((sev[0] * 1 + sev[1] * 3 + sev[2] * 6 + sev[3] * 10) / (Math.max(1, sum(sev, (x) => x)) * 10)) * 100 : 0;
    const sevMax = Math.max(1, ...sev);

    // Clients
    const clients = (s.top_clients || []).slice(0, 6);
    const cMax = Math.max(1, ...clients.map((c) => (c.requests || 0) + (c.dns || 0)));

    // Domaines
    const domains = (s.top_domains || []).slice(0, 7);
    const dTotal = Math.max(1, sum(s.top_domains || [], (d) => d.requests));

    const live = state.liveRange;
    const chartH = 268;

    return `
      ${services()}

      ${kpiCards(kpis, series)}

      <section class="panel">
          <div class="panel-head">
            <div>
              <h3 class="panel-title">Trafic : <span class="k1">Requêtes web</span> <span class="vs">VS</span> <span class="k2">DNS</span></h3>
              <div class="panel-sub">Une mesure par seconde · survolez la courbe pour le détail</div>
            </div>
            <div class="panel-tools">
              <div class="legend"><span><i style="background:var(--s1)"></i>Web</span><span><i style="background:var(--s2)"></i>DNS</span><span style="color:var(--inspect)"><i style="background:var(--inspect)"></i>Activité réseau</span><span style="color:var(--block)"><i class="dash"></i>Bloquées</span></div>
              <div class="seg inline" id="range-seg">
                <button data-live="60" class="${live === 60 ? "active" : ""}">1 min</button>
                <button data-live="300" class="${live === 300 ? "active" : ""}">5 min</button>
              </div>
            </div>
          </div>
          ${timeChart({
            id: "live",
            fill: true,
            points: series,
            height: chartH,
            series: [
              { key: "dns", label: "DNS", color: "var(--s2)", fillStyle: "solid", fillOpacity: 0.3, width: 2 },
              { key: "requests", label: "Web", color: "var(--s1)", fillStyle: "glow", fillOpacity: 0.46, width: 2.2 },
              { key: "bytes", label: "Activité réseau", color: "var(--inspect)", axis: 2, fill: false, width: 1.8 },
              { key: "blocked", label: "Bloquées", color: "var(--s3)", fill: false, dash: true, width: 1.4 },
            ],
            yFmt2: (v) => `${fmtBytes(v)}/s`,
            xLabel: (p) => hhmmss(p.t),
            tip: (p, i, all) => {
              const prev = all[i - 1];
              const delta = prev && prev.requests ? ((p.requests - prev.requests) / prev.requests) * 100 : null;
              return tipHtml(hhmmss(p.t), `${fmtNum(p.requests)} req/s`, [
                ["var(--s2)", "DNS", `${fmtNum(p.dns)} /s`],
                ["var(--s3)", "Bloquées", fmtNum(p.blocked)],
                ["var(--muted)", "Débit", `${fmtBytes(p.bytes)}/s`],
                ["var(--warn)", "Alertes", fmtNum(p.alerts)],
              ], delta);
            },
          })}
      </section>

      <div class="grid">
        <section class="panel c5">
          <div class="panel-head"><div><h3 class="panel-title">Taux clés</h3><div class="panel-sub">Depuis le démarrage du moteur</div></div></div>
          <div class="rings">
            <div class="ring-cell">${scoreRing({ value: blockRate, color: "var(--block)", center: fmtPct(blockRate), label: "Bloquées", size: "sm" })}<div class="ring-lbl"><b>${fmtNum(t.blocked)}</b> / ${fmtNum(t.requests)} req.</div></div>
            <div class="ring-cell">${scoreRing({ value: cacheRate, color: "var(--s2)", center: fmtPct(cacheRate), label: "Cache DNS", size: "sm" })}<div class="ring-lbl"><b>${fmtNum(t.dns_cached)}</b> / ${fmtNum(t.dns_queries)} req.</div></div>
            <div class="ring-cell">${scoreRing({ value: inspRate, color: "var(--inspect)", center: fmtPct(inspRate), label: "HTTPS inspecté", size: "sm" })}<div class="ring-lbl"><b>${fmtNum(inspected)}</b> / ${fmtNum(recent.length)} récentes</div></div>
          </div>
        </section>

        <section class="panel c3">
          <div class="panel-head"><div><h3 class="panel-title">Gravité</h3><div class="panel-sub">Indice de risque des alertes</div></div>
            <button class="icon-btn sm" data-jump="alerts" title="Alertes">${ico("arrow")}</button></div>
          ${scoreRing({
            value: risk,
            color: risk >= 75 ? "var(--block)" : risk >= 50 ? "var(--warn)" : risk >= 25 ? "var(--yellow)" : "var(--ok)",
            center: `${Math.round(risk)}`,
            label: !t.alerts ? "Aucun risque" : risk >= 75 ? "Risque critique" : risk >= 50 ? "Risque élevé" : risk >= 25 ? "Risque modéré" : "Risque faible",
            parts: SEV.map(([, , c], i) => ({ v: sev[i], color: c })),
          })}
          <div class="sev-list" style="margin-top:6px">${SEV.map(([, l, c], i) => `
            <div class="sev" style="--c:${c}"><span class="sev-n">${l}</span>
              <span class="sev-track"><span class="sev-fill" style="width:${(sev[i] / sevMax) * 100}%"></span><span class="sev-mark" style="left:${(sev[i] / sevMax) * 100}%"></span></span>
              <span class="sev-v">${fmtCompact(sev[i])}</span></div>`).join("")}</div>
        </section>

        <section class="panel c4">
          <div class="panel-head"><div><h3 class="panel-title">Clients</h3><div class="panel-sub">Requêtes web, DNS et blocages</div></div>
            <div class="legend"><span><i style="background:var(--s1)"></i>Web</span><span><i style="background:var(--s2)"></i>DNS</span></div></div>
          <div class="bars">${clients.map((c) => {
            const w = (v) => ((v || 0) / cMax) * 100;
            return `<div class="bar-row">
              <span class="bar-name mono">${esc(c.client)}${c.alerts ? ` <span class="badge danger" style="margin-left:4px">${c.alerts}</span>` : ""}</span>
              <span class="bar-val">${fmtCompact((c.requests || 0) + (c.dns || 0))}</span>
              <span class="bar-track"><span class="a" style="width:${w(c.requests)}%"></span><span class="b" style="width:${w(c.dns)}%"></span></span>
            </div>`;
          }).join("") || `<div class="loading small">Aucun client pour l'instant</div>`}</div>
        </section>
      </div>

      <div class="grid">
        <section class="panel flush c7">
          <div class="panel-head"><div><h3 class="panel-title">Domaines les plus demandés</h3><div class="panel-sub">${plural((s.top_domains || []).length, "domaine suivi", "domaines suivis")}</div></div>
            <button class="btn btn-sm btn-ghost" data-jump="traffic">Tout le trafic ${ico("arrow", "ico-sm")}</button></div>
          <table class="mini-table">
            <thead><tr><th>Domaine</th><th class="r">Requêtes</th><th class="r">Bloquées</th><th class="r">Volume</th><th class="r">Clients</th><th style="width:26%">Part</th></tr></thead>
            <tbody>${domains.map((d, i) => `
              <tr>
                <td class="mono cell-host ${i === 0 ? "first" : ""}" title="${esc(d.domain)}">${esc(d.domain)}</td>
                <td class="r num">${fmtNum(d.requests)}</td>
                <td class="r num" style="color:${d.blocked ? "var(--block)" : "var(--faint)"}">${fmtNum(d.blocked)}</td>
                <td class="r num">${fmtBytes(d.bytes)}</td>
                <td class="r num">${d.clients}</td>
                <td><div class="inbar"><span class="inbar-track"><span class="inbar-fill ${d.blocked >= d.requests && d.requests ? "block" : ""}" style="width:${pct(d.requests, dTotal)}%"></span></span><span class="inbar-v">${fmtPct(pct(d.requests, dTotal))}</span></div></td>
              </tr>`).join("") || `<tr><td colspan="6" class="empty">En attente de trafic…</td></tr>`}</tbody>
          </table>
        </section>

        <section class="panel c5">
          <div class="panel-head"><div><h3 class="panel-title">Débit par seconde</h3><div class="panel-sub">Octets reçus et envoyés</div></div>
            <div class="legend"><span><i style="background:var(--inspect)"></i>Reçus</span><span><i style="background:var(--s2)"></i>Envoyés</span></div></div>
          ${timeChart({
            id: "bw",
            points: series.slice(-40),
            height: 230,
            series: [
              { key: "bytes_down", label: "Reçus", color: "var(--inspect)", fillStyle: "glow", fillOpacity: 0.46, width: 2.2 },
              { key: "bytes_up", label: "Envoyés", color: "var(--s2)", fillStyle: "fade", fillOpacity: 0.28, width: 2 },
            ],
            yFmt: (v) => (v ? fmtBytes(v) : "0"),
            xLabel: (p) => hhmmss(p.t),
            tip: (p) => tipHtml(hhmmss(p.t), `${fmtBytes(p.bytes)}/s`, [
              ["var(--s1)", "Reçus", fmtBytes(p.bytes_down)],
              ["var(--s2)", "Envoyés", fmtBytes(p.bytes_up)],
            ]),
          })}
        </section>
      </div>

      <section class="panel">
        <div class="panel-head">
          <div><h3 class="panel-title">Profil de détection</h3><div class="panel-sub">Alertes et clients concernés par type</div></div>
          <div class="legend"><span><i style="background:var(--s1)"></i>Alertes</span><span><i style="background:var(--s2)"></i>Clients distincts</span></div>
        </div>
        <div class="detect-row">
          <div class="detect-radar">${radar(KINDS.map(([, l]) => l), [
            { values: KINDS.map(([k]) => (clientsByKind[k]?.size || 0) / clientMax), color: "var(--s2)" },
            { values: KINDS.map(([k]) => (byKind[k] || 0) / kindMax), color: "var(--s1)" },
          ])}</div>
          <div class="score-grid wide">${KINDS.map(([k, l]) => `
            <div class="score"><span class="score-n ${byKind[k] ? "on" : ""}">${fmtCompact(byKind[k] || 0)}</span><span class="score-l">${esc(l)}</span></div>`).join("")}</div>
        </div>
      </section>

      <section class="panel flush">
        <div class="panel-head"><div><h3 class="panel-title">Flux en direct</h3><div class="panel-sub">Dernières requêtes vues par le proxy</div></div>
          <span class="badge ${state.paused ? "warn" : "ok"}">${state.paused ? "En pause" : "En direct"}</span></div>
        <div class="feed">${recent.slice(-8).reverse().map((r) => `
          <div class="feed-row">
            <span class="mono faint">${fmtTime(r.ts)}</span>
            <span class="method">${esc(r.method)}</span>
            <span class="host mono">${esc(r.host)}<span class="faint">${esc(r.path || "")}</span></span>
            <span class="mono muted">${esc(r.client)}</span>
            ${actionBadge(r.action)}
          </div>`).join("") || `<div class="loading small">En attente de requêtes…</div>`}</div>
      </section>`;
  }

  /* ── Pages de liste ─────────────────────────────────────── */
  function chartPanel(head, chart) {
    return `<section class="panel"><div class="panel-head">${head}</div>${chart}</section>`;
  }

  function listToolbar(prefix, q, placeholder, selectHtml, count) {
    return `
      <div class="panel-head" style="padding:12px 14px">
        <div class="toolbar" style="flex:1">
          <label class="input-ico">${ico("search", "ico-sm")}<input class="input" id="${prefix}-q" placeholder="${esc(placeholder)}" value="${esc(q)}"></label>
          ${selectHtml}
          <span class="spacer"></span>
          <span class="muted small">${count}</span>
          <button class="btn btn-sm" id="exp-${prefix}-csv">${ico("export")}CSV</button>
          <button class="btn btn-sm" id="exp-${prefix}-json">${ico("export")}JSON</button>
        </div>
      </div>`;
  }

  const actionSelect = (id, v) => `
    <select class="input" id="${id}" style="width:170px">
      <option value="all" ${v === "all" ? "selected" : ""}>Toutes les actions</option>
      <option value="allow" ${v === "allow" ? "selected" : ""}>Autorisées</option>
      <option value="block" ${v === "block" ? "selected" : ""}>Bloquées</option>
    </select>`;

  function renderTraffic() {
    const s = state.snapshot;
    if (!s) return `<div class="loading">Chargement…</div>`;
    const t = s.totals;
    const all = s.recent_http || [];
    const q = state.trafficFilter.q.toLowerCase(), act = state.trafficFilter.action;
    const rows = all.filter((r) => (act === "all" || r.action === act) && (!q || `${r.client} ${r.host} ${r.path || ""} ${r.user_agent || ""}`.toLowerCase().includes(q))).slice().reverse();
    const https = all.filter((r) => r.scheme === "https").length;
    const series = (s.series || []).map((p) => ({ ...p, allowed: Math.max(0, p.requests - p.blocked), bytes: (p.bytes_up || 0) + (p.bytes_down || 0) }));

    return `
      ${kpiCards([
        ["Requêtes", plural(t.active_connections, "connexion active", "connexions actives"), fmtCompact(t.requests), "var(--s1)", "requests", "traffic"],
        ["Bloquées", `${fmtPct(pct(t.blocked, t.requests))} des requêtes`, fmtCompact(t.blocked), t.blocked ? "var(--block)" : "", "blocked", "shield"],
        ["HTTPS inspecté", `${fmtNum(https)} sur ${fmtNum(all.length)} récentes`, fmtPct(pct(https, all.length)), "var(--inspect)", null, "lock", pct(https, all.length)],
        ["Volume relayé", `↑ ${fmtBytes(t.bytes_up)} envoyés`, fmtBytes(t.bytes_up + t.bytes_down), "", "bytes", "download"],
      ], series)}
      ${chartPanel(`<div><h3 class="panel-title">Requêtes par seconde</h3><div class="panel-sub">40 dernières secondes</div></div><div class="legend"><span><i style="background:var(--s1)"></i>Autorisées</span><span><i style="background:var(--block)"></i>Bloquées</span></div>`,
        timeChart({
          id: "tr-histo", height: 170, points: series.slice(-40),
          series: [
            { key: "allowed", color: "var(--s1)", fillStyle: "glow", fillOpacity: 0.46, width: 2.2 },
            { key: "blocked", color: "var(--block)", fill: false, width: 1.8 },
          ],
          xLabel: (p) => hhmmss(p.t),
          tip: (p) => tipHtml(hhmmss(p.t), `${fmtNum(p.requests)} req/s`, [["var(--s1)", "Autorisées", fmtNum(p.allowed)], ["var(--block)", "Bloquées", fmtNum(p.blocked)]]),
        }))}
      <section class="panel flush">
        ${listToolbar("tr", state.trafficFilter.q, "Filtrer domaine, client, chemin, user-agent…", actionSelect("tr-act", act), `${fmtNum(rows.length)} entrées`)}
        <div class="table-wrap"><table class="data">
          <thead><tr><th>Heure</th><th>Client</th><th>Proto</th><th>Méthode</th><th>Hôte et chemin</th><th>Statut</th><th>Durée</th><th>Volume</th><th>Action</th></tr></thead>
          <tbody>${rows.slice(0, 250).map((r) => `
            <tr>
              <td class="mono faint nowrap">${fmtTime(r.ts)}</td>
              <td class="mono nowrap">${esc(r.client)}</td>
              <td>${schemeBadge(r.scheme)}</td>
              <td class="method">${esc(r.method)}</td>
              <td class="mono wrap">${esc(r.host)}${r.path ? `<span class="faint">${esc(r.path)}</span>` : ""}</td>
              <td class="mono" style="color:${r.status >= 400 ? "var(--block)" : r.status >= 300 ? "var(--warn)" : "var(--muted)"}">${r.status || "—"}</td>
              <td class="mono muted nowrap">${r.duration_ms != null ? `${fmtNum(r.duration_ms)} ms` : "—"}</td>
              <td class="mono nowrap">${fmtBytes((r.bytes_up || 0) + (r.bytes_down || 0))}</td>
              <td class="nowrap">${actionBadge(r.action)}${r.reason ? ` <span class="faint small">${esc(r.reason)}</span>` : ""}</td>
            </tr>`).join("") || `<tr><td colspan="9" class="empty">Aucune requête</td></tr>`}</tbody>
        </table></div>
      </section>`;
  }

  function renderDns() {
    const s = state.snapshot;
    if (!s) return `<div class="loading">Chargement…</div>`;
    const t = s.totals;
    const all = s.recent_dns || [];
    const q = state.dnsFilter.q.toLowerCase(), act = state.dnsFilter.action;
    const rows = all.filter((r) => (act === "all" || r.action === act) && (!q || `${r.client} ${r.qname} ${r.qtype}`.toLowerCase().includes(q))).slice().reverse();
    const lat = all.filter((r) => !r.cached);
    const avgLat = lat.length ? sum(lat, (r) => r.latency_ms) / lat.length : 0;

    return `
      ${kpiCards([
        ["Requêtes DNS", "UDP et TCP", fmtCompact(t.dns_queries), "var(--s2)", "dns", "dns"],
        ["Bloquées", `${fmtPct(pct(t.dns_blocked, t.dns_queries))} des requêtes`, fmtCompact(t.dns_blocked), t.dns_blocked ? "var(--block)" : "", null, "shield", pct(t.dns_blocked, t.dns_queries)],
        ["Servies du cache", plural(t.dns_cached, "réponse locale", "réponses locales"), fmtPct(pct(t.dns_cached, t.dns_queries)), "var(--s2)", null, "refresh", pct(t.dns_cached, t.dns_queries)],
        ["Latence amont", "moyenne hors cache", `${Math.round(avgLat)} ms`, "", null, "clock", clamp(avgLat / 2, 0, 100)],
      ], s.series || [])}
      ${chartPanel(`<div><h3 class="panel-title">Requêtes DNS par seconde</h3><div class="panel-sub">40 dernières secondes</div></div>`,
        timeChart({
          id: "dns-histo", height: 170, points: (s.series || []).slice(-40),
          series: [{ key: "dns", color: "var(--s2)", fillStyle: "glow", fillOpacity: 0.44, width: 2.2 }],
          xLabel: (p) => hhmmss(p.t),
          tip: (p) => tipHtml(hhmmss(p.t), `${fmtNum(p.dns)} req/s`, []),
        }))}
      <section class="panel flush">
        ${listToolbar("dns", state.dnsFilter.q, "Filtrer domaine, client, type…", actionSelect("dns-act", act), `${fmtNum(rows.length)} requêtes`)}
        <div class="table-wrap"><table class="data">
          <thead><tr><th>Heure</th><th>Client</th><th>Domaine</th><th>Type</th><th>Réponse</th><th>Latence</th><th>Action</th></tr></thead>
          <tbody>${rows.slice(0, 250).map((r) => `
            <tr>
              <td class="mono faint nowrap">${fmtTime(r.ts)}</td>
              <td class="mono nowrap">${esc(r.client)}</td>
              <td class="mono wrap">${esc(r.qname)}</td>
              <td><span class="badge muted plain">${esc(r.qtype)}</span></td>
              <td class="mono nowrap" style="color:${r.rcode === "NOERROR" ? "var(--muted)" : "var(--warn)"}">${esc(r.rcode)} ${r.cached ? `<span class="badge brand plain">cache</span>` : ""}</td>
              <td class="mono muted nowrap">${r.latency_ms} ms</td>
              <td class="nowrap">${actionBadge(r.action)}${r.reason ? ` <span class="faint small">${esc(r.reason)}</span>` : ""}</td>
            </tr>`).join("") || `<tr><td colspan="7" class="empty">Aucune requête DNS</td></tr>`}</tbody>
        </table></div>
      </section>`;
  }

  function renderAlerts() {
    const s = state.snapshot;
    if (!s) return `<div class="loading">Chargement…</div>`;
    const q = state.alertsFilter.q.toLowerCase(), sevF = state.alertsFilter.severity;
    const rows = (s.alerts || []).filter((a) => (sevF === "all" || a.severity === sevF) && (!q || `${a.client} ${a.target} ${a.detail} ${a.kind} ${a.rule_name || ""}`.toLowerCase().includes(q))).slice().reverse();
    const sev = s.alerts_by_severity || [0, 0, 0, 0];
    const byKind = (s.alerts_by_kind || []).slice().sort((a, b) => b[1] - a[1]);
    const byKindMap = Object.fromEntries(byKind);

    return `
      ${kpiCards(SEV.slice().reverse().map(([, l, c], j) => {
        const v = sev[3 - j], tot = Math.max(1, sum(sev, (x) => x));
        return [l, v ? `${fmtPct(pct(v, tot))} des alertes` : "aucune alerte", fmtNum(v), v ? c : "", null, "alert", pct(v, tot)];
      }))}
      ${chartPanel(`<div><h3 class="panel-title">Répartition par type</h3><div class="panel-sub">${plural(s.totals.alerts, "alerte", "alertes")} depuis le démarrage</div></div>`,
        s.totals.alerts
          ? donutChart(KINDS.map(([k, l], i) => [k, byKindMap[k] || 0, l, kindColor(k, i)]), plural(s.totals.alerts, "alerte", "alertes"))
          : `<div class="loading small" style="padding:30px">Aucune alerte détectée</div>`)}
      <section class="panel flush">
        ${listToolbar("al", state.alertsFilter.q, "Filtrer cible, client, détail…", `
          <select class="input" id="al-sev" style="width:170px">
            <option value="all" ${sevF === "all" ? "selected" : ""}>Toutes les gravités</option>
            ${SEV.slice().reverse().map(([k, l]) => `<option value="${k}" ${sevF === k ? "selected" : ""}>${l}</option>`).join("")}
          </select>`, `${fmtNum(rows.length)} alertes`)}
        <div class="table-wrap"><table class="data">
          <thead><tr><th>Heure</th><th>Gravité</th><th>Type</th><th>Client</th><th>Cible</th><th>Score</th><th>Détail</th></tr></thead>
          <tbody>${rows.slice(0, 250).map((a) => `
            <tr>
              <td class="mono faint nowrap">${fmtTime(a.ts)}</td>
              <td>${severityBadge(a.severity)}</td>
              <td class="nowrap">${esc(a.rule_name || kindLabel(a.kind))}</td>
              <td class="mono nowrap">${esc(a.client)}</td>
              <td class="mono wrap">${esc(a.target)}</td>
              <td><div class="inbar" style="min-width:90px"><span class="inbar-track"><span class="inbar-fill block" style="width:${clamp((a.score || 0) * 100, 0, 100)}%"></span></span><span class="inbar-v">${Math.round((a.score || 0) * 100)}</span></div></td>
              <td class="muted">${esc(a.detail)}</td>
            </tr>`).join("") || `<tr><td colspan="7" class="empty">Aucune alerte</td></tr>`}</tbody>
        </table></div>
      </section>`;
  }

  /* ── Historique ─────────────────────────────────────────── */
  function heatmap(points) {
    if (!points || !points.length) return `<div class="loading small">Aucune donnée sur 7 jours</div>`;
    const days = [];
    const map = new Map();
    points.forEach((p) => {
      const d = new Date(p.t * 60000);
      const key = d.toDateString();
      if (!map.has(key)) { map.set(key, new Array(24).fill(0)); days.push([key, d]); }
      map.get(key)[d.getHours()] += (p.requests || 0) + (p.dns || 0);
    });
    const recent = days.slice(-7);
    const max = Math.max(1, ...recent.flatMap(([k]) => map.get(k)));
    const lvl = (v) => (v <= 0 ? 0 : Math.ceil((v / max) * 5));
    const shade = (l) => (l === 0 ? "var(--raised)" : `color-mix(in srgb, var(--s1) ${[0, 22, 40, 58, 78, 100][l]}%, var(--raised))`);
    let html = "";
    recent.forEach(([k, d]) => {
      html += `<span class="heat-y">${esc(d.toLocaleDateString("fr-FR", { weekday: "short" }).replace(".", ""))}</span>`;
      map.get(k).forEach((v, h) => {
        html += `<span class="heat-cell" style="background:${shade(lvl(v))}" title="${esc(d.toLocaleDateString("fr-FR", { weekday: "long", day: "numeric", month: "long" }))} · ${h} h : ${fmtNum(v)} requêtes"></span>`;
      });
    });
    html += `<span></span>${Array.from({ length: 24 }, (_, h) => `<span class="heat-x">${h % 3 === 0 ? `${h} h` : ""}</span>`).join("")}`;
    return `<div class="heat">${html}</div>
      <div class="heat-scale" style="justify-content:flex-end;margin-top:6px">Moins ${[0, 1, 2, 3, 4, 5].map((l) => `<span style="background:${shade(l)}"></span>`).join("")} Plus · pic ${fmtNum(max)}/h</div>`;
  }

  function renderHistory() {
    const d = state.historyData;
    const ranges = [["1h", "1 h"], ["24h", "24 h"], ["7j", "7 j"], ["30j", "30 j"]];
    const bar = `
      <div class="toolbar">
        <div class="seg inline">${ranges.map(([k, l]) => `<button data-range="${k}" class="${state.historyRange === k ? "active" : ""}">${l}</button>`).join("")}</div>
        <span class="spacer"></span>
        <button class="btn btn-sm" id="hist-refresh">${ico("refresh")}Actualiser</button>
      </div>`;
    if (!d) return `${bar}<div class="loading">Chargement de l'historique…</div>`;
    if (d.error) return `${bar}<div class="banner err">${ico("alert")}${esc(d.error)}</div>`;
    const tot = d.totals?.totals || d.totals || {};
    const pts = d.series || [];
    const hp = pts.map((p) => ({ ...p, total: (p.requests || 0) + (p.dns || 0) }));
    // Fenêtre la plus chargée, environ un quart de la période.
    const win = Math.max(2, Math.round(hp.length / 4));
    let peak = [0, Math.min(hp.length - 1, win - 1)], best = -1, acc = 0;
    hp.forEach((p, i) => {
      acc += p.total;
      if (i >= win) acc -= hp[i - win].total;
      if (i >= win - 1 && acc > best) { best = acc; peak = [i - win + 1, i]; }
    });
    // Deux repères : les deux points les plus hauts de la période de pointe.
    const peakMarks = hp.map((p, i) => [p.total, i]).filter(([, i]) => i >= peak[0] && i <= peak[1])
      .sort((a, b) => b[0] - a[0]).slice(0, 2).filter(([v]) => v > 0).map(([, i]) => i).sort((a, b) => a - b);
    const long = state.historyRange === "7j" || state.historyRange === "30j";
    const lbl = (p) => {
      const dt = new Date(p.t * 60000);
      return long ? dt.toLocaleDateString("fr-FR", { day: "2-digit", month: "short" }) : dt.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
    };

    return `
      ${bar}
      ${kpiCards([
        ["Requêtes web", `${fmtNum(tot.blocked)} bloquées`, fmtCompact(tot.requests), "var(--s1)", "requests"],
        ["Requêtes DNS", `${fmtNum(tot.dns_blocked || 0)} bloquées`, fmtCompact(tot.dns), "var(--s2)", "dns"],
        ["Volume", `↑ ${fmtBytes(tot.bytes_up)} envoyés`, fmtBytes((tot.bytes_up || 0) + (tot.bytes_down || 0)), "var(--text)", "bytes_down"],
        ["Alertes", "sur la période", fmtNum(tot.alerts), tot.alerts ? "var(--block)" : "var(--text)", "alerts"],
      ], pts)}

      <section class="panel">
        <div class="panel-head"><div><h3 class="panel-title">Évolution du trafic</h3>
          <div class="panel-sub">Agrégation par ${esc(d.stepLabel)} · période la plus chargée en orange</div></div>
          <div class="legend"><span><i style="background:var(--s1)"></i>Web</span><span><i style="background:color-mix(in srgb, var(--s1) 45%, transparent)"></i>Web + DNS</span><span><i style="background:var(--focus)"></i>Pointe</span></div></div>
        ${timeChart({
          id: "hist", points: hp, height: 300,
          focus: hp.length >= 8 ? {
            barKey: "total", barColor: "var(--s1)", range: peak, marks: peakMarks,
            label: (p) => `<b>Web : ${fmtCompact(p.requests)}</b><span>Total : ${fmtCompact(p.total)}</span>`,
          } : null,
          series: [
            { key: "requests", color: "var(--s1)", fillOpacity: 0.55, width: 2 },
          ],
          xLabel: lbl,
          tip: (p, i, all) => {
            const prev = all[i - 1];
            const delta = prev && prev.requests ? ((p.requests - prev.requests) / prev.requests) * 100 : null;
            return tipHtml(new Date(p.t * 60000).toLocaleString("fr-FR", { hour12: false, day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }),
              `${fmtNum(p.requests)} req.`, [
                ["var(--s2)", "DNS", fmtNum(p.dns)],
                ["var(--s3)", "Bloquées", fmtNum(p.blocked)],
                ["var(--muted)", "Volume", fmtBytes((p.bytes_up || 0) + (p.bytes_down || 0))],
                ["var(--warn)", "Alertes", fmtNum(p.alerts)],
              ], delta);
          },
        })}
      </section>

      <div class="grid">
        <section class="panel c7">
          <div class="panel-head"><div><h3 class="panel-title">Activité par heure</h3><div class="panel-sub">Requêtes web et DNS sur les 7 derniers jours</div></div></div>
          ${state.heatData ? heatmap(state.heatData) : `<div class="loading small">Chargement…</div>`}
        </section>
        <section class="panel c5">
          <div class="panel-head"><div><h3 class="panel-title">Alertes par période</h3><div class="panel-sub">Nombre d'alertes par intervalle</div></div></div>
          ${timeChart({
            id: "hist-al", points: pts, height: 190,
            series: [{ key: "alerts", color: "var(--block)", fillStyle: "glow", fillOpacity: 0.46, width: 2.2 }],
            xLabel: lbl,
            tip: (p) => tipHtml(lbl(p), `${fmtNum(p.alerts)} alertes`, []),
          })}
        </section>
      </div>

      <section class="panel flush">
        <div class="panel-head"><div><h3 class="panel-title">Alertes enregistrées</h3><div class="panel-sub">${fmtNum((d.alerts || []).length)} dernières</div></div></div>
        <div class="table-wrap"><table class="data">
          <thead><tr><th>Date</th><th>Gravité</th><th>Type</th><th>Client</th><th>Cible</th><th>Détail</th></tr></thead>
          <tbody>${(d.alerts || []).map((a) => `
            <tr>
              <td class="mono faint nowrap">${fmtDateTime(a.ts)}</td>
              <td>${severityBadge(a.severity)}</td>
              <td class="nowrap">${esc(a.rule_name || kindLabel(a.kind))}</td>
              <td class="mono nowrap">${esc(a.client)}</td>
              <td class="mono wrap">${esc(a.target)}</td>
              <td class="muted">${esc(a.detail)}</td>
            </tr>`).join("") || `<tr><td colspan="6" class="empty">Aucune alerte sur la période</td></tr>`}</tbody>
        </table></div>
      </section>`;
  }

  /* ── Configuration ──────────────────────────────────────── */
  const sw = (id, on, attrs = "") => `<label class="switch"><input type="checkbox" ${id ? `id="${id}"` : ""} ${attrs} ${on ? "checked" : ""}><span></span></label>`;
  const optRow = (icon, hue, title, desc, control) => `
    <div class="opt-row"><div class="opt-main"><span class="opt-ico" style="--hue:${hue}">${ico(icon)}</span>
      <div style="min-width:0"><div class="opt-t">${title}</div>${desc ? `<div class="opt-d mono" title="${esc(desc)}">${esc(desc)}</div>` : ""}</div></div>${control}</div>`;

  function renderFilter() {
    if (!state.configData) return `<div class="loading">Chargement de la configuration…</div>`;
    const f = state.configData.config.filter;
    const st = state.status || {};
    const cats = (state.snapshot?.blocked_by_category || []).slice().sort((a, b) => b[1] - a[1]);
    const cMax = Math.max(1, ...cats.map(([, v]) => v));
    const hues = ["#F59E0B", "#F6465D", "#A855F7", "#3B82F6", "#06B6D4", "#10B981"];

    return `
      <div class="toolbar">
        <button class="btn btn-primary" id="btn-update-lists" ${state.listUpdateBusy ? "disabled" : ""}>${ico("download")}${state.listUpdateBusy ? "Téléchargement…" : "Mettre à jour les listes"}</button>
        <button class="btn" id="btn-reload-filter">${ico("refresh")}Recharger le filtrage</button>
        <span class="spacer"></span>
        <span class="badge brand plain">${fmtNum(st.filter_domains || 0)} domaines actifs</span>
        ${st.lists_updated_ms ? `<span class="muted small">mises à jour le ${fmtDateTime(st.lists_updated_ms)}</span>` : ""}
      </div>
      ${(st.filter_errors || []).length ? `<div class="banner err">${ico("alert")}${esc(st.filter_errors.join(" · "))}</div>` : ""}

      <div class="grid">
        <section class="panel c7">
          <div class="panel-head"><div><h3 class="panel-title">Listes de blocage</h3><div class="panel-sub">${(f.lists || []).filter((l) => l.enabled).length} actives sur ${(f.lists || []).length}</div></div>
            <div class="sec-title"><span class="muted small">Filtrage activé</span>${sw("flt-enabled", f.enabled)}</div></div>
          <div>${(f.lists || []).map((l, i) => optRow("list", hues[i % hues.length], `${esc(l.name)} <span class="badge muted plain" style="margin-left:6px">${esc(l.category)}</span>`, l.url, sw(null, l.enabled, `data-list-idx="${i}"`))).join("") || `<div class="loading small">Aucune liste configurée</div>`}</div>
        </section>

        <section class="panel c5">
          <div class="panel-head"><div><h3 class="panel-title">Blocages par catégorie</h3><div class="panel-sub">Depuis le démarrage</div></div></div>
          <div class="bars">${cats.map(([c, v], i) => `
            <div class="bar-row"><span class="bar-name">${esc(c)}</span><span class="bar-val" style="color:${hues[i % hues.length]}">${fmtNum(v)}</span>
              <span class="bar-track" style="height:6px"><span style="width:${(v / cMax) * 100}%;background:${hues[i % hues.length]}"></span></span></div>`).join("") || `<div class="loading small">Aucun blocage pour l'instant</div>`}</div>
        </section>
      </div>

      <section class="panel">
        <div class="panel-head"><h3 class="panel-title">Listes manuelles et types de fichiers</h3>
          <button class="btn btn-primary" id="btn-save-filter">${ico("check")}Enregistrer et appliquer</button></div>
        <div class="form-grid">
          <div class="field"><label>Domaines bloqués (un par ligne)</label><textarea class="input code" style="min-height:150px" id="flt-block" spellcheck="false">${esc((f.block_domains || []).join("\n"))}</textarea></div>
          <div class="field"><label>Exceptions toujours autorisées (un par ligne)</label><textarea class="input code" style="min-height:150px" id="flt-allow" spellcheck="false">${esc((f.allow_domains || []).join("\n"))}</textarea></div>
        </div>
        <div class="field"><label>Extensions bloquées</label><input class="input mono" id="flt-ext" value="${esc((f.blocked_extensions || []).join(", "))}"><span class="hint">Séparées par des virgules, par exemple : exe, msi, scr</span></div>
      </section>`;
  }

  function renderRules() {
    if (!state.rulesData) return `<div class="loading">Chargement des règles…</div>`;
    const rd = state.rulesData;
    const rules = rd.rules || [];
    return `
      <div class="toolbar">
        <button class="btn btn-primary" id="btn-save-rules">${ico("check")}Enregistrer et recharger</button>
        <button class="btn" id="btn-reload-rules">${ico("refresh")}Recharger depuis le disque</button>
        <span class="spacer"></span>
        <span class="muted small mono">${esc(rd.path || "")}</span>
      </div>
      ${rd.error ? `<div class="banner err">${ico("alert")}Erreur de syntaxe : ${esc(rd.error)}</div>` : ""}
      <div class="grid">
        <section class="panel c7">
          <div class="panel-head"><h3 class="panel-title">Fichier TOML</h3><span class="muted small">Ctrl+S pour enregistrer</span></div>
          <textarea id="rules-editor" class="input code" spellcheck="false">${esc(rd.content || "")}</textarea>
        </section>
        <section class="panel flush c5">
          <div class="panel-head"><div><h3 class="panel-title">Règles analysées</h3><div class="panel-sub">${rules.filter((r) => r.enabled).length} actives sur ${rules.length}</div></div></div>
          <div class="table-wrap" style="max-height:none"><table class="data">
            <thead><tr><th>Identifiant</th><th>Nom</th><th>Gravité</th><th>État</th></tr></thead>
            <tbody>${rules.map((r) => `
              <tr><td class="mono">${esc(r.id)}</td><td>${esc(r.name)}</td><td>${severityBadge(({ faible: "low", moyenne: "medium", haute: "high", critique: "critical" })[String(r.severity).toLowerCase()] || String(r.severity).toLowerCase())}</td>
                <td>${r.enabled ? `<span class="badge ok">Active</span>` : `<span class="badge muted">Inactive</span>`}</td></tr>`).join("") || `<tr><td colspan="4" class="empty">Aucune règle</td></tr>`}</tbody>
          </table></div>
        </section>
      </div>`;
  }

  function renderSettings() {
    if (!state.configData) return `<div class="loading">Chargement de la configuration…</div>`;
    const cd = state.configData, c = cd.config;
    const field = (label, id, value, extra = "", hint = "") => `<div class="field"><label for="${id}">${label}</label><input class="input ${extra.includes("mono") ? "mono" : ""}" id="${id}" value="${esc(value ?? "")}" ${extra.replace("mono", "")}>${hint ? `<span class="hint">${hint}</span>` : ""}</div>`;
    return `
      ${cd.restart_needed ? `<div class="banner">${ico("info")}Certains paramètres (adresses d'écoute, TLS ou mode) ne s'appliqueront qu'au redémarrage de <code>ferrox-web</code>.</div>` : ""}
      <div class="grid">
        <section class="panel c6">
          <div class="panel-head"><div class="sec-title"><span class="opt-ico" style="--hue:#6366F1">${ico("server")}</span><h3 class="panel-title">Proxy</h3></div>${sw("cfg-proxy-en", c.proxy.enabled)}</div>
          <div class="form-grid">
            ${field("Adresse d'écoute", "cfg-proxy-listen", c.proxy.listen, "mono")}
            ${field("Réseaux autorisés", "cfg-proxy-allow", (c.proxy.allow || []).join(", "), "mono", "CIDR séparés par des virgules")}
            ${field("Réseaux internes joignables", "cfg-proxy-internal", (c.proxy.allow_internal || []).join(", "), "mono placeholder='aucun'", "Bloqués par défaut. CIDR séparés par des virgules")}
            ${field("Transparent HTTP", "cfg-tr-http", c.proxy.transparent_http, "mono placeholder='désactivé'")}
            ${field("Transparent HTTPS", "cfg-tr-https", c.proxy.transparent_https, "mono placeholder='désactivé'")}
          </div>
        </section>
        <section class="panel c6">
          <div class="panel-head"><div class="sec-title"><span class="opt-ico" style="--hue:#3B82F6">${ico("dns")}</span><h3 class="panel-title">DNS</h3></div>${sw("cfg-dns-en", c.dns.enabled)}</div>
          <div class="form-grid">
            ${field("Adresse d'écoute", "cfg-dns-listen", c.dns.listen, "mono")}
            ${field("Résolveurs amont", "cfg-dns-up", (c.dns.upstreams || []).join(", "), "mono", "Séparés par des virgules")}
          </div>
        </section>
        <section class="panel c6">
          <div class="panel-head"><div class="sec-title"><span class="opt-ico" style="--hue:#10B981">${ico("shield")}</span><h3 class="panel-title">Interception TLS et autorité de certification</h3></div>${sw("cfg-tls-mitm", c.tls.mitm)}</div>
          <div class="form-grid">
            ${field("Validité de la CA (jours)", "cfg-tls-days", c.tls.ca_validity_days, "type='number' min='1'")}
            <div class="field"><label>Certificat</label><div class="input mono" style="display:flex;align-items:center;gap:8px;overflow:hidden"><span class="dot ${cd.ca_exists ? "ok" : "off"}"></span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(cd.ca_path)}">${esc(cd.ca_path)}</span></div></div>
          </div>
          <div class="toolbar">
            <button class="btn btn-sm" id="btn-ca-gen">${ico("key")}Générer la CA</button>
            <button class="btn btn-sm btn-danger" id="btn-ca-renew">${ico("refresh")}Régénérer</button>
            <a class="btn btn-sm" href="/api/v1/ca/download">${ico("download")}CA (.pem)</a>
            <a class="btn btn-sm" href="/api/v1/pac">${ico("download")}proxy.pac</a>
          </div>
        </section>
        <section class="panel c6">
          <div class="panel-head"><div class="sec-title"><span class="opt-ico" style="--hue:#06B6D4">${ico("pulse")}</span><h3 class="panel-title">Détection, journaux et API</h3></div></div>
          <div class="form-grid">
            ${field("Seuil de régularité des balises (CV)", "cfg-det-cv", c.detect.beacon.max_cv, "type='number' step='0.01'")}
            ${field("Occurrences minimales d'une balise", "cfg-det-min", c.detect.beacon.min_events, "type='number'")}
            ${field("Exfiltration (Mo par requête)", "cfg-det-mb", c.detect.exfil.single_upload_mb, "type='number'")}
            ${field("Rétention des journaux (jours)", "cfg-log-ret", c.log.retention_days, "type='number'")}
            ${field("Dossier des journaux", "cfg-log-dir", c.log.dir, "mono placeholder='par défaut'")}
            ${field("Jeton API Bearer", "cfg-api-tok", c.api.token, "type='password' placeholder='aucun'")}
          </div>
        </section>
      </div>
      <div class="toolbar">
        <button class="btn btn-primary" id="btn-save-settings">${ico("check")}Enregistrer la configuration</button>
        <span class="muted small mono">${esc(cd.config_file)}</span>
      </div>`;
  }

  /* ── Évènements de page ─────────────────────────────────── */
  function bindViewEvents() {
    document.querySelectorAll("#view [data-jump]").forEach((b) => b.addEventListener("click", () => switchPage(b.dataset.jump)));
    const on = (id, ev, fn) => $(id)?.addEventListener(ev, fn);

    if (state.page === "overview") {
      document.querySelectorAll("[data-live]").forEach((b) => b.addEventListener("click", () => {
        state.liveRange = Number(b.dataset.live);
        localStorage.setItem("ferrox_range", state.liveRange);
        clearHover();
        poll(true);
      }));
    } else if (state.page === "traffic") {
      on("tr-q", "input", (e) => { state.trafficFilter.q = e.target.value; render(); });
      on("tr-act", "change", (e) => { state.trafficFilter.action = e.target.value; render(); });
      on("exp-tr-csv", "click", () => exportData("traffic", "csv"));
      on("exp-tr-json", "click", () => exportData("traffic", "json"));
    } else if (state.page === "dns") {
      on("dns-q", "input", (e) => { state.dnsFilter.q = e.target.value; render(); });
      on("dns-act", "change", (e) => { state.dnsFilter.action = e.target.value; render(); });
      on("exp-dns-csv", "click", () => exportData("dns", "csv"));
      on("exp-dns-json", "click", () => exportData("dns", "json"));
    } else if (state.page === "alerts") {
      on("al-q", "input", (e) => { state.alertsFilter.q = e.target.value; render(); });
      on("al-sev", "change", (e) => { state.alertsFilter.severity = e.target.value; render(); });
      on("exp-al-csv", "click", () => exportData("alerts", "csv"));
      on("exp-al-json", "click", () => exportData("alerts", "json"));
    } else if (state.page === "history") {
      document.querySelectorAll("[data-range]").forEach((b) => b.addEventListener("click", () => { state.historyRange = b.dataset.range; state.historyData = null; render(); loadHistory(); }));
      on("hist-refresh", "click", loadHistory);
    } else if (state.page === "filter") {
      on("btn-update-lists", "click", async () => {
        state.listUpdateBusy = true; render();
        try {
          const r = await api("/api/v1/filter/update-lists", { method: "POST" });
          toast(`Listes mises à jour : ${plural(r.total_domains, "domaine", "domaines")}`);
          await poll(true);
        } catch (e) { toast(e.message, "err"); } finally { state.listUpdateBusy = false; render(); }
      });
      on("btn-reload-filter", "click", async () => {
        try {
          const r = await api("/api/v1/filter/reload", { method: "POST" });
          toast(`Filtrage rechargé : ${plural(r.total_domains, "domaine", "domaines")}`);
          await poll(true);
        } catch (e) { toast(e.message, "err"); }
      });
      on("btn-save-filter", "click", async () => {
        const next = structuredClone(state.configData.config);
        next.filter.enabled = $("flt-enabled").checked;
        document.querySelectorAll("[data-list-idx]").forEach((cb) => { next.filter.lists[Number(cb.dataset.listIdx)].enabled = cb.checked; });
        const lines = (v) => v.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        next.filter.block_domains = lines($("flt-block").value);
        next.filter.allow_domains = lines($("flt-allow").value);
        next.filter.blocked_extensions = $("flt-ext").value.split(",").map((x) => x.trim()).filter(Boolean);
        await saveConfig(next);
      });
    } else if (state.page === "rules") {
      const save = async () => {
        try {
          const r = await api("/api/v1/rules", { method: "PUT", body: JSON.stringify({ content: $("rules-editor").value }) });
          toast(`Règles enregistrées (${r.enabled} actives)`);
          await loadRules();
        } catch (e) { toast(e.message, "err"); }
      };
      on("btn-save-rules", "click", save);
      on("btn-reload-rules", "click", loadRules);
      on("rules-editor", "keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); save(); }
        if (e.key === "Tab") {
          e.preventDefault();
          const el = e.target, a = el.selectionStart;
          el.setRangeText("  ", a, el.selectionEnd, "end");
        }
      });
    } else if (state.page === "settings") {
      on("btn-ca-gen", "click", async () => {
        try { await api("/api/v1/ca/generate", { method: "POST" }); toast("Autorité de certification prête"); await loadConfig(); } catch (e) { toast(e.message, "err"); }
      });
      on("btn-ca-renew", "click", async () => {
        if (!confirm("Régénérer la CA invalidera l'ancienne sur les postes clients. Continuer ?")) return;
        try { await api("/api/v1/ca/renew", { method: "POST" }); toast("CA régénérée"); await loadConfig(); } catch (e) { toast(e.message, "err"); }
      });
      on("btn-save-settings", "click", async () => {
        const next = structuredClone(state.configData.config);
        const csv = (v) => v.split(",").map((x) => x.trim()).filter(Boolean);
        const v = (id) => $(id).value.trim();
        next.proxy.enabled = $("cfg-proxy-en").checked;
        next.proxy.listen = v("cfg-proxy-listen");
        next.proxy.transparent_http = v("cfg-tr-http") || null;
        next.proxy.transparent_https = v("cfg-tr-https") || null;
        next.proxy.allow = csv($("cfg-proxy-allow").value);
        next.proxy.allow_internal = csv($("cfg-proxy-internal").value);
        next.dns.enabled = $("cfg-dns-en").checked;
        next.dns.listen = v("cfg-dns-listen");
        next.dns.upstreams = csv($("cfg-dns-up").value);
        next.tls.mitm = $("cfg-tls-mitm").checked;
        next.tls.ca_validity_days = Number(v("cfg-tls-days")) || 365;
        next.detect.beacon.max_cv = Number(v("cfg-det-cv")) || 0.15;
        next.detect.beacon.min_events = Number(v("cfg-det-min")) || 6;
        next.detect.exfil.single_upload_mb = Number(v("cfg-det-mb")) || 50;
        next.log.retention_days = Number(v("cfg-log-ret")) || 30;
        next.log.dir = v("cfg-log-dir") || null;
        next.api.token = v("cfg-api-tok") || null;
        await saveConfig(next);
      });
    }
  }

  async function saveConfig(next) {
    try {
      const r = await api("/api/v1/config", { method: "PUT", body: JSON.stringify(next) });
      toast(r.restart_needed ? "Enregistré : redémarrage requis pour certains paramètres" : "Configuration enregistrée et appliquée");
      await loadConfig();
      await poll(true);
    } catch (e) { toast(e.message, "err"); }
  }

  /* ── Rendu ──────────────────────────────────────────────── */
  /* ── À propos ───────────────────────────────────────────── */
  const CODENAMES = { "0.2": "Rempart" };
  const TECH = [
    ["rust", "Rust"], [null, "Tokio"], [null, "Hyper"], [null, "rustls"],
    [null, "Hickory DNS"], ["sqlite", "SQLite"], ["html5", "HTML"], ["css", "CSS"], ["javascript", "JavaScript"],
  ];
  const NOW = [
    ["traffic", "Proxy explicite et transparent, HTTP et HTTPS par SNI"],
    ["dns", "DNS filtrant avec cache, DGA, tunnels et rafales NXDOMAIN"],
    ["alert", "Détection : balises C2, exfiltration, User-Agent d'outils"],
    ["rules", "Règles TOML personnalisées, rechargées à chaud"],
    ["lock", "Contrôle d'accès : réseaux, ports CONNECT, auth Basic"],
    ["history", "Historique SQLite, journaux ECS prêts pour un SIEM"],
  ];
  const NEXT = [
    ["globe", "DNS chiffré : DoH et DoT, côté client et vers l'amont"],
    ["pulse", "HTTP/3 et QUIC visibles par le proxy"],
    ["file", "Décompression Brotli et zstd pour l'inspection"],
    ["list", "Liste des suffixes publics, moins de faux positifs"],
    ["shield", "État de détection conservé au redémarrage"],
  ];
  const LINKS = [
    ["linkedin", "LinkedIn", "Félix TOVIGNAN", "https://www.linkedin.com/in/f%C3%A9lix-tovignan-95a22737a/"],
    ["github", "GitHub", "VISCHENZISCH", "https://github.com/VISCHENZISCH"],
    ["whatsapp", "WhatsApp", "+229 01 99 84 15 19", "https://wa.me/2290199841519"],
  ];

  function renderAbout() {
    const v = state.status?.version || "";
    const code = CODENAMES[v.split(".").slice(0, 2).join(".")];
    const list = (items, cls) => `<ul class="about-list ${cls}">${items.map(([i, t]) => `<li>${ico(i, "about-li-ico")}<span>${esc(t)}</span></li>`).join("")}</ul>`;
    return `
      <section class="panel about-hero">
        <img src="/assets/logo.svg" alt="" class="about-logo">
        <div class="about-id">
          <div class="about-name">Ferrox</div>
          <div class="about-tag">Proxy web et DNS de surveillance réseau, en Rust, pour les labos et l'usage personnel.</div>
          <div class="about-ver">${v ? `<span class="badge brand plain">v${esc(v)}</span>` : ""}${code ? `<span class="muted small">« ${esc(code)} »</span>` : ""}<span class="faint small">Licence MIT</span></div>
        </div>
        <div class="about-tech">${TECH.map(([logo, n]) => `<span class="tech">${logo ? `<img src="/assets/brand/${logo}.svg" alt="">` : ""}${esc(n)}</span>`).join("")}</div>
      </section>

      <div class="grid">
        <section class="panel c6">
          <div class="panel-head"><div><h3 class="panel-title">Aujourd'hui${v ? ` · v${esc(v)}` : ""}</h3><div class="panel-sub">Ce que fait Ferrox</div></div></div>
          ${list(NOW, "now")}
        </section>
        <section class="panel c6">
          <div class="panel-head"><div><h3 class="panel-title">Prochaines versions</h3><div class="panel-sub">Feuille de route</div></div></div>
          ${list(NEXT, "next")}
        </section>
      </div>

      <section class="panel about-author">
        <div class="author-avatar">FT</div>
        <div class="author-id">
          <div class="author-name">Félix TOVIGNAN</div>
          <div class="author-role">Spécialiste en cybersécurité · DevSecOps · Développeur de solutions de sécurité</div>
        </div>
        <div class="author-links">${LINKS.map(([logo, label, handle, href]) => `
          <a class="author-link" href="${href}" target="_blank" rel="noopener noreferrer">
            <img src="/assets/brand/${logo}.svg" alt="" class="${logo === "github" ? "brand-mono" : ""}">
            <span><b>${esc(label)}</b><small>${esc(handle)}</small></span>
          </a>`).join("")}</div>
      </section>`;
  }

  const RENDER = { overview: renderOverview, traffic: renderTraffic, dns: renderDns, alerts: renderAlerts, history: renderHistory, filter: renderFilter, rules: renderRules, settings: renderSettings, about: renderAbout };

  function render(enter = false) {
    const meta = PAGES[state.page];
    $("page-title").textContent = meta.title;
    $("page-subtitle").textContent = meta.sub;
    document.title = `${meta.title} · Ferrox`;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === state.page));

    const view = $("view");
    const active = document.activeElement;
    const activeId = active?.id;
    const sel = active && "selectionStart" in active ? [active.selectionStart, active.selectionEnd] : null;
    const wraps = [...view.querySelectorAll(".table-wrap")].map((w) => w.scrollTop);

    view.classList.toggle("enter", enter);
    view.innerHTML = RENDER[state.page]();
    applyIcons(view);
    bindViewEvents();
    bindCharts();
    measureCharts();

    view.querySelectorAll(".table-wrap").forEach((w, i) => { if (wraps[i]) w.scrollTop = wraps[i]; });
    if (activeId && activeId !== "global-search" && $(activeId) && view.contains($(activeId))) {
      const el = $(activeId);
      el.focus({ preventScroll: true });
      if (sel && typeof el.setSelectionRange === "function") try { el.setSelectionRange(sel[0], sel[1]); } catch { /* champ sans sélection */ }
    }
  }

  // Pages éditables : on ne les réécrit pas pendant la saisie.
  const LIVE_PAGES = ["overview", "traffic", "dns", "alerts"];

  function updateChrome() {
    const s = state.snapshot, st = state.status;
    if (!s) return;
    // Chiffres en cases de largeur fixe : le chrono ne bouge pas d'une seconde à l'autre.
    $("uptime-pill").innerHTML = fmtClock(s.uptime_s).replace(/\d/g, (d) => `<i>${d}</i>`);
    const n = s.totals.alerts;
    $("nav-alerts").textContent = n > 999 ? "999+" : n;
    $("nav-alerts").classList.toggle("hidden", n === 0);
    $("bell-dot").classList.toggle("hidden", n === 0);
    state.ratePeak = Math.max(state.ratePeak * 0.995, state.rateDown + state.rateUp, 1);
    $("engine-sub").textContent = `${fmtBytes(state.rateDown + state.rateUp)}/s · ${plural(s.totals.active_connections, "connexion", "connexions")}`;
    $("engine-alerts-n").textContent = n > 99 ? "99+" : n;
    $("engine-alerts-n").classList.toggle("hidden", n === 0);
    if (st?.version) $("side-version").textContent = `Proxy · DNS · v${st.version}`;
    if (st?.version) $("crumb-ver").textContent = st.version;
    $("status-label").textContent = !state.online ? "Hors ligne" : state.paused ? "En pause" : "En direct";
    const box = $("engine-box");
    box.classList.toggle("paused", state.online && state.paused);
    box.classList.toggle("offline", !state.online);
  }

  /* ── Chargements ────────────────────────────────────────── */
  async function loadHistory() {
    const map = { "1h": [1, 1, "minute"], "24h": [24, 30, "30 minutes"], "7j": [168, 360, "6 heures"], "30j": [720, 1440, "jour"] };
    const [hours, step, stepLabel] = map[state.historyRange] || map["24h"];
    try {
      const [s, alerts, heat] = await Promise.all([
        api(`/api/v1/history/series?hours=${hours}&step=${step}`),
        api(`/api/v1/history/alerts?limit=200`),
        api(`/api/v1/history/series?hours=168&step=60`).catch(() => null),
      ]);
      state.historyData = { series: s.series, totals: s.totals, alerts, stepLabel };
      state.heatData = heat ? heat.series : [];
    } catch (e) {
      state.historyData = { error: e.message };
    }
    if (state.page === "history") render();
  }

  async function loadConfig() {
    try { state.configData = await api("/api/v1/config"); } catch (e) { toast(e.message, "err"); }
    if (state.page === "filter" || state.page === "settings") render();
  }

  async function loadRules() {
    try { state.rulesData = await api("/api/v1/rules"); } catch (e) { toast(e.message, "err"); }
    if (state.page === "rules") render();
  }

  let polling = false;
  async function poll(force = false) {
    if ((state.paused && !force) || polling) return;
    polling = true;
    try {
      const [snap, st] = await Promise.all([
        api(`/api/v1/snapshot?recent=300&alerts=300&series=${state.liveRange}&top=10`),
        api("/api/v1/status"),
      ]);
      if (state.prevTotals) {
        state.rateUp = Math.max(0, snap.totals.live_bytes_up - state.prevTotals.live_bytes_up);
        state.rateDown = Math.max(0, snap.totals.live_bytes_down - state.prevTotals.live_bytes_down);
      }
      state.prevTotals = snap.totals;
      state.snapshot = snap;
      state.status = st;
      state.online = true;
      updateChrome();
      if (LIVE_PAGES.includes(state.page)) render();
      else if (state.page === "about" && st?.version && !$("view").querySelector(".about-ver .badge")) render();
    } catch {
      state.online = false;
      updateChrome();
    } finally {
      polling = false;
    }
  }

  function switchPage(page) {
    if (!PAGES[page]) return;
    clearHover();
    state.page = page;
    $("side").classList.remove("open");
    if (page === "history") loadHistory();
    else if (page === "filter" || page === "settings") loadConfig();
    else if (page === "rules") loadRules();
    render(true);
    window.scrollTo({ top: 0 });
    if (location.hash.slice(1) !== page) history.replaceState(null, "", `#${page}`);
  }

  function setTheme(t) {
    state.theme = t;
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("ferrox_theme", t);
    document.querySelectorAll("[data-theme-set]").forEach((b) => b.classList.toggle("active", b.dataset.themeSet === t));
  }

  function setPaused(p) {
    state.paused = p;
    $("btn-pause").classList.toggle("paused", p);
    $("pause-label").textContent = p ? "Reprendre" : "Pause";
    $("pause-ico").setAttribute("data-ico", p ? "play" : "pause");
    $("engine-pause-ico").setAttribute("data-ico", p ? "play" : "pause");
    $("engine-pause").title = p ? "Reprendre (Ctrl+P)" : "Mettre en pause (Ctrl+P)";
    applyIcons($("btn-pause"));
    applyIcons($("engine-pause"));
    updateChrome();
    if (!p) poll();
  }

  /* ── Démarrage ──────────────────────────────────────────── */
  const qTheme = new URLSearchParams(location.search).get("theme");
  setTheme(qTheme === "light" || qTheme === "dark" ? qTheme : state.theme);
  applyIcons();
  if (PAGES[location.hash.slice(1)]) state.page = location.hash.slice(1);
  window.addEventListener("hashchange", () => { const p = location.hash.slice(1); if (PAGES[p] && p !== state.page) switchPage(p); });

  document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => switchPage(b.dataset.page)));
  document.querySelectorAll("[data-theme-set]").forEach((b) => b.addEventListener("click", () => setTheme(b.dataset.themeSet)));
  $("brand-home").addEventListener("click", () => switchPage("overview"));
  $("btn-alerts-bell").addEventListener("click", () => switchPage("alerts"));
  $("btn-pause").addEventListener("click", () => setPaused(!state.paused));
  $("engine-pause").addEventListener("click", () => setPaused(!state.paused));
  $("engine-alerts").addEventListener("click", () => $("btn-alerts-bell").click());
  $("btn-menu").addEventListener("click", () => $("side").classList.toggle("open"));

  $("global-search").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    state.trafficFilter.q = e.target.value.trim();
    e.target.blur();
    switchPage("traffic");
  });

  $("token-form").addEventListener("submit", (e) => e.preventDefault());
  $("token-submit").addEventListener("click", () => {
    state.token = $("token-input").value.trim();
    sessionStorage.setItem("ferrox_token", state.token);
    $("auth-modal").classList.add("hidden");
    poll(true);
  });
  let resizeT = 0;
  window.addEventListener("resize", () => {
    clearTimeout(resizeT);
    resizeT = setTimeout(() => { if (document.querySelector(".chart[data-chart]")) render(); }, 120);
  });

  window.addEventListener("keydown", (e) => {
    if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement?.tagName || "")) {
      e.preventDefault();
      $("global-search").focus();
      return;
    }
    if (!e.ctrlKey && !e.metaKey) return;
    const idx = Number(e.key) - 1;
    if (idx >= 0 && idx < ORDER.length) { e.preventDefault(); switchPage(ORDER[idx]); }
    else if (e.key.toLowerCase() === "p") { e.preventDefault(); setPaused(!state.paused); }
  });
  window.addEventListener("scroll", () => { if (state.hover) clearHover(); }, { passive: true });

  switchPage(state.page);
  poll(true);
  setInterval(() => { if (!document.hidden) poll(); }, 1000);
})();
