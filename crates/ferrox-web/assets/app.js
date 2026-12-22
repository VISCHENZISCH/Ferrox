(() => {
  const PAGES = {
    overview: { title: "Vue d'ensemble", sub: "Ce qui traverse le réseau, en direct" },
    traffic: { title: "Trafic web", sub: "Requêtes HTTP et HTTPS vues par le proxy" },
    dns: { title: "DNS", sub: "Requêtes de noms reçues par le résolveur" },
    alerts: { title: "Alertes", sub: "Comportements suspects détectés" },
    history: { title: "Historique", sub: "Activité et alertes conservées sur disque" },
    rules: { title: "Règles", sub: "Détections personnalisées décrites en TOML" },
    filter: { title: "Filtrage", sub: "Listes, catégories, exceptions et types de fichiers" },
    settings: { title: "Paramètres", sub: "Écoute, interception, journaux et API" },
  };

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
    trafficFilter: { q: "", action: "all" },
    dnsFilter: { q: "", action: "all" },
    alertsFilter: { q: "", severity: "all" },
    historyRange: "24h",
    historyData: null,
    configData: null,
    rulesData: null,
    listUpdateBusy: false,
  };

  document.documentElement.setAttribute("data-theme", state.theme);

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n < 1024) return `${n} o`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} Ko`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} Mo`;
    return `${(n / 1073741824).toFixed(2)} Go`;
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString("fr-FR");
  }

  function fmtUptime(s) {
    const sec = Number(s || 0);
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}j ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${sec % 60}s`;
  }

  function fmtTime(ms) {
    if (!ms) return "—";
    return new Date(ms).toLocaleTimeString("fr-FR", { hour12: false });
  }

  function fmtDateTime(ms) {
    if (!ms) return "—";
    return new Date(ms).toLocaleString("fr-FR", { hour12: false });
  }

  function toast(msg, kind = "ok") {
    const box = $("toast-container");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    const res = await fetch(path, { ...opts, headers });
    if (res.status === 401) {
      $("auth-modal").classList.remove("hidden");
      throw new Error("Authentification requise");
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      throw new Error((data && data.error) || `Erreur HTTP ${res.status}`);
    }
    return data;
  }

  function renderChart(points, valueKey, secondaryKey = null) {
    if (!points || points.length < 2) {
      return `<div class="muted small" style="padding:24px 0;text-align:center;">En attente de données…</div>`;
    }
    const w = 720, h = 160, pad = 10;
    const maxVal = Math.max(1, ...points.map((p) => Number(p[valueKey] || 0) + Number(secondaryKey ? p[secondaryKey] || 0 : 0)));
    const stepX = (w - pad * 2) / (points.length - 1);
    const toY = (v) => h - pad - ((v / maxVal) * (h - pad * 2));

    const pts1 = points.map((p, i) => `${(pad + i * stepX).toFixed(1)},${toY(Number(p[valueKey] || 0)).toFixed(1)}`).join(" ");
    const area1 = `${pad},${h - pad} ${pts1} ${(pad + (points.length - 1) * stepX).toFixed(1)},${h - pad}`;

    let secPath = "";
    if (secondaryKey) {
      const pts2 = points.map((p, i) => `${(pad + i * stepX).toFixed(1)},${toY(Number(p[secondaryKey] || 0)).toFixed(1)}`).join(" ");
      secPath = `<polyline fill="none" stroke="var(--danger)" stroke-width="1.8" points="${pts2}" />`;
    }

    return `
      <svg viewBox="0 0 ${w} ${h}" class="chart-box" preserveAspectRatio="none">
        <line x1="${pad}" y1="${h - pad}" x2="${w - pad}" y2="${h - pad}" stroke="var(--line)" />
        <line x1="${pad}" y1="${pad}" x2="${w - pad}" y2="${pad}" stroke="var(--line)" stroke-dasharray="3 3" />
        <polygon fill="var(--accent)" fill-opacity="0.16" points="${area1}" />
        <polyline fill="none" stroke="var(--accent-ink)" stroke-width="2" points="${pts1}" />
        ${secPath}
      </svg>
    `;
  }

  function downloadBlob(filename, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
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
    if (format === "json") {
      downloadBlob(`ferrox-${kind}.json`, "application/json", JSON.stringify(rows, null, 2));
      return;
    }
    if (!rows || !rows.length) { toast("Aucune donnée à exporter", "err"); return; }
    const keys = Object.keys(rows[0]);
    const csv = [keys.join(","), ...rows.map((r) => keys.map((k) => JSON.stringify(r[k] ?? "")).join(","))].join("\n");
    downloadBlob(`ferrox-${kind}.csv`, "text/csv;charset=utf-8", csv);
  }

  function actionBadge(action) {
    return action === "block"
      ? `<span class="badge danger">Bloqué</span>`
      : `<span class="badge ok">Autorisé</span>`;
  }

  function severityBadge(sev) {
    const map = { low: ["Faible", "muted"], medium: ["Moyenne", "warn"], high: ["Haute", "danger"], critical: ["Critique", "crit"] };
    const [lbl, cls] = map[sev] || [sev, "muted"];
    return `<span class="badge ${cls}">${esc(lbl)}</span>`;
  }

  function schemeBadge(s) {
    if (s === "https") return `<span class="badge inspect">HTTPS</span>`;
    if (s === "tunnel") return `<span class="badge muted">TUNNEL</span>`;
    return `<span class="badge muted">HTTP</span>`;
  }

  function applyIcons() {
    document.querySelectorAll("[data-ico]").forEach((el) => {
      const name = el.getAttribute("data-ico");
      const url = `url(/assets/icons/${name}.svg)`;
      el.style.webkitMaskImage = url;
      el.style.maskImage = url;
    });
  }
  applyIcons();

  function renderStatusStrip(st) {
    const findListener = (prefix) => (st?.listeners || []).find(([k]) => k.startsWith(prefix))?.[1];
    const proxyAddr = findListener("Proxy");
    const dnsAddr = findListener("DNS");
    const apiAddr = findListener("API");
    const tls = st?.mitm
      ? (st.ca_days_left != null && st.ca_days_left < 30 ? ["warn", `CA expire dans ${st.ca_days_left} j`] : ["inspect", "déchiffrement actif"])
      : ["faint", "tunnels seulement"];
    const lists = st?.lists_updated_ms
      ? ["ok", `${fmtNum(st.filter_domains)} domaines`]
      : ["warn", "à télécharger"];
    const rules = st?.rules_error
      ? ["danger", "fichier invalide"]
      : ["ok", `${st?.rules_loaded ?? 0} actives`];

    const items = [
      ["Proxy", proxyAddr ? "ok" : "faint", proxyAddr || "désactivé", "settings", "svc-indigo", "server"],
      ["DNS", dnsAddr ? "ok" : "faint", dnsAddr || "désactivé", "settings", "svc-blue", "dns"],
      ["Interception TLS", tls[0], tls[1], "settings", "svc-green", "shield"],
      ["Listes de blocage", lists[0], lists[1], "filter", "svc-amber", "filter"],
      ["Règles de détection", rules[0], rules[1], "rules", "svc-cyan", "rules"],
      ["API et métriques", apiAddr ? "ok" : "faint", apiAddr || "désactivée", "settings", "svc-violet", "chart"],
    ];

    return `
      <div class="status-strip">
        ${items.map(([lbl, dotCls, val, to, themeCls, ico]) => `
          <button class="service-item ${themeCls}" data-jump="${to}">
            <span class="service-orb"><span class="ico" data-ico="${ico}"></span></span>
            <div class="service-meta">
              <div class="service-label">${esc(lbl)}</div>
              <div class="service-val"><span class="dot ${dotCls}"></span><span>${esc(val)}</span></div>
            </div>
          </button>
        `).join("")}
      </div>
    `;
  }

  function renderOverview() {
    const s = state.snapshot;
    const st = state.status;
    if (!s) return `<div class="card muted">Chargement des métriques…</div>`;
    const t = s.totals;
    const blockPct = t.requests ? ((t.blocked / t.requests) * 100).toFixed(1) : "0.0";
    const cachePct = t.dns_queries ? ((t.dns_cached / t.dns_queries) * 100).toFixed(1) : "0.0";

    return `
      ${renderStatusStrip(st)}

      <div class="grid-4">
        <div class="card">
          <div class="kpi-label">Requêtes Web</div>
          <div class="kpi-value">${fmtNum(t.requests)}</div>
          <div class="kpi-sub">${fmtNum(t.blocked)} bloquées (${blockPct}%)</div>
        </div>
        <div class="card">
          <div class="kpi-label">Débit temps réel</div>
          <div class="kpi-value">${fmtBytes(state.rateDown)}/s</div>
          <div class="kpi-sub">↑ ${fmtBytes(state.rateUp)}/s · ${fmtNum(t.active_connections)} actives</div>
        </div>
        <div class="card">
          <div class="kpi-label">Requêtes DNS</div>
          <div class="kpi-value">${fmtNum(t.dns_queries)}</div>
          <div class="kpi-sub">${fmtNum(t.dns_blocked)} bloquées · ${cachePct}% cache</div>
        </div>
        <div class="card">
          <div class="kpi-label">Alertes</div>
          <div class="kpi-value">${fmtNum(t.alerts)}</div>
          <div class="kpi-sub">Volume : ↓ ${fmtBytes(t.bytes_down)} / ↑ ${fmtBytes(t.bytes_up)}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Pouls du trafic (requêtes / bloquées)</h3>
          <span class="muted small">${s.series.length} s</span>
        </div>
        ${renderChart(s.series, "requests", "blocked")}
      </div>

      <div class="grid-2">
        <div class="card-flush">
          <div class="card-flush-head"><h3 class="card-title">Principaux domaines</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Domaine</th><th>Req.</th><th>Bloq.</th><th>Volume</th></tr></thead>
              <tbody>
                ${(s.top_domains || []).map((d) => `
                  <tr>
                    <td class="mono">${esc(d.domain)}</td>
                    <td class="mono">${fmtNum(d.requests)}</td>
                    <td class="mono">${fmtNum(d.blocked)}</td>
                    <td class="mono">${fmtBytes(d.bytes)}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4" class="muted">Aucun domaine</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>

        <div class="card-flush">
          <div class="card-flush-head"><h3 class="card-title">Principaux clients</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Client</th><th>Req.</th><th>DNS</th><th>Alertes</th></tr></thead>
              <tbody>
                ${(s.top_clients || []).map((c) => `
                  <tr>
                    <td class="mono">${esc(c.client)}</td>
                    <td class="mono">${fmtNum(c.requests)}</td>
                    <td class="mono">${fmtNum(c.dns)}</td>
                    <td class="mono">${fmtNum(c.alerts)}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4" class="muted">Aucun client</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }

  function renderTraffic() {
    const s = state.snapshot;
    if (!s) return `<div class="card muted">Chargement…</div>`;
    const q = state.trafficFilter.q.toLowerCase();
    const act = state.trafficFilter.action;
    const rows = (s.recent_http || []).filter((r) => {
      if (act !== "all" && r.action !== act) return false;
      if (q && !`${r.client} ${r.host} ${r.path || ""} ${r.user_agent || ""}`.toLowerCase().includes(q)) return false;
      return true;
    }).slice().reverse();

    return `
      <div class="toolbar">
        <input class="input" id="tr-q" placeholder="Filtrer domaine, client, chemin…" value="${esc(state.trafficFilter.q)}">
        <select class="input" id="tr-act">
          <option value="all" ${act === "all" ? "selected" : ""}>Toutes actions</option>
          <option value="allow" ${act === "allow" ? "selected" : ""}>Autorisées</option>
          <option value="block" ${act === "block" ? "selected" : ""}>Bloquées</option>
        </select>
        <button class="btn btn-sm" id="exp-tr-csv">Export CSV</button>
        <button class="btn btn-sm" id="exp-tr-json">Export JSON</button>
        <span class="muted small" style="margin-left:auto;">${rows.length} entrées</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Heure</th><th>Client</th><th>Proto</th><th>Méthode</th><th>Hôte / Chemin</th><th>Statut</th><th>Volume</th><th>Action</th></tr></thead>
          <tbody>
            ${rows.slice(0, 200).map((r) => `
              <tr>
                <td class="mono muted">${fmtTime(r.ts)}</td>
                <td class="mono">${esc(r.client)}</td>
                <td>${schemeBadge(r.scheme)}</td>
                <td class="mono">${esc(r.method)}</td>
                <td class="mono">${esc(r.host)}${r.path ? `<span class="muted">${esc(r.path)}</span>` : ""}</td>
                <td class="mono">${r.status || "—"}</td>
                <td class="mono">${fmtBytes((r.bytes_up || 0) + (r.bytes_down || 0))}</td>
                <td>${actionBadge(r.action)}${r.reason ? ` <span class="muted small">${esc(r.reason)}</span>` : ""}</td>
              </tr>
            `).join("") || `<tr><td colspan="8" class="muted">Aucune requête</td></tr>`}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderDns() {
    const s = state.snapshot;
    if (!s) return `<div class="card muted">Chargement…</div>`;
    const q = state.dnsFilter.q.toLowerCase();
    const act = state.dnsFilter.action;
    const rows = (s.recent_dns || []).filter((r) => {
      if (act !== "all" && r.action !== act) return false;
      if (q && !`${r.client} ${r.qname} ${r.qtype}`.toLowerCase().includes(q)) return false;
      return true;
    }).slice().reverse();

    return `
      <div class="toolbar">
        <input class="input" id="dns-q" placeholder="Filtrer domaine, client, type…" value="${esc(state.dnsFilter.q)}">
        <select class="input" id="dns-act">
          <option value="all" ${act === "all" ? "selected" : ""}>Toutes actions</option>
          <option value="allow" ${act === "allow" ? "selected" : ""}>Autorisées</option>
          <option value="block" ${act === "block" ? "selected" : ""}>Bloquées</option>
        </select>
        <button class="btn btn-sm" id="exp-dns-csv">Export CSV</button>
        <button class="btn btn-sm" id="exp-dns-json">Export JSON</button>
        <span class="muted small" style="margin-left:auto;">${rows.length} requêtes</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Heure</th><th>Client</th><th>Domaine</th><th>Type</th><th>Réponse</th><th>Latence</th><th>Action</th></tr></thead>
          <tbody>
            ${rows.slice(0, 200).map((r) => `
              <tr>
                <td class="mono muted">${fmtTime(r.ts)}</td>
                <td class="mono">${esc(r.client)}</td>
                <td class="mono">${esc(r.qname)}</td>
                <td class="mono">${esc(r.qtype)}</td>
                <td class="mono">${esc(r.rcode)} ${r.cached ? `<span class="badge muted">cache</span>` : ""}</td>
                <td class="mono">${r.latency_ms} ms</td>
                <td>${actionBadge(r.action)}${r.reason ? ` <span class="muted small">${esc(r.reason)}</span>` : ""}</td>
              </tr>
            `).join("") || `<tr><td colspan="7" class="muted">Aucune requête DNS</td></tr>`}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderAlerts() {
    const s = state.snapshot;
    if (!s) return `<div class="card muted">Chargement…</div>`;
    const q = state.alertsFilter.q.toLowerCase();
    const sev = state.alertsFilter.severity;
    const rows = (s.alerts || []).filter((a) => {
      if (sev !== "all" && a.severity !== sev) return false;
      if (q && !`${a.client} ${a.target} ${a.detail} ${a.kind}`.toLowerCase().includes(q)) return false;
      return true;
    }).slice().reverse();

    return `
      <div class="toolbar">
        <input class="input" id="al-q" placeholder="Filtrer cible, client, détail…" value="${esc(state.alertsFilter.q)}">
        <select class="input" id="al-sev">
          <option value="all" ${sev === "all" ? "selected" : ""}>Toutes gravités</option>
          <option value="critical" ${sev === "critical" ? "selected" : ""}>Critique</option>
          <option value="high" ${sev === "high" ? "selected" : ""}>Haute</option>
          <option value="medium" ${sev === "medium" ? "selected" : ""}>Moyenne</option>
          <option value="low" ${sev === "low" ? "selected" : ""}>Faible</option>
        </select>
        <button class="btn btn-sm" id="exp-al-csv">Export CSV</button>
        <button class="btn btn-sm" id="exp-al-json">Export JSON</button>
        <span class="muted small" style="margin-left:auto;">${rows.length} alertes</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Heure</th><th>Gravité</th><th>Type</th><th>Client</th><th>Cible</th><th>Détail</th></tr></thead>
          <tbody>
            ${rows.slice(0, 200).map((a) => `
              <tr>
                <td class="mono muted">${fmtTime(a.ts)}</td>
                <td>${severityBadge(a.severity)}</td>
                <td>${esc(a.rule_name || a.kind)}</td>
                <td class="mono">${esc(a.client)}</td>
                <td class="mono">${esc(a.target)}</td>
                <td>${esc(a.detail)}</td>
              </tr>
            `).join("") || `<tr><td colspan="6" class="muted">Aucune alerte</td></tr>`}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderHistory() {
    const d = state.historyData;
    const ranges = [["1h", "1 h"], ["24h", "24 h"], ["7j", "7 j"], ["30j", "30 j"]];
    const bar = `
      <div class="toolbar">
        ${ranges.map(([k, lbl]) => `<button class="btn btn-sm ${state.historyRange === k ? "btn-primary" : ""}" data-range="${k}">${lbl}</button>`).join("")}
        <button class="btn btn-sm" id="hist-refresh" style="margin-left:auto;">Actualiser</button>
      </div>
    `;
    if (!d) return `${bar}<div class="card muted">Chargement de l'historique SQLite…</div>`;
    if (d.error) return `${bar}<div class="card muted">${esc(d.error)}</div>`;

    const tot = d.totals || {};
    return `
      ${bar}
      <div class="grid-4">
        <div class="card"><div class="kpi-label">Requêtes</div><div class="kpi-value">${fmtNum(tot.requests)}</div></div>
        <div class="card"><div class="kpi-label">Bloquées</div><div class="kpi-value">${fmtNum(tot.blocked)}</div></div>
        <div class="card"><div class="kpi-label">DNS</div><div class="kpi-value">${fmtNum(tot.dns)}</div></div>
        <div class="card"><div class="kpi-label">Alertes</div><div class="kpi-value">${fmtNum(tot.alerts)}</div></div>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Historique du trafic</h3></div>
        ${renderChart(d.series || [], "requests", "blocked")}
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Alertes enregistrées</h3></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Date</th><th>Gravité</th><th>Type</th><th>Client</th><th>Cible</th><th>Détail</th></tr></thead>
            <tbody>
              ${(d.alerts || []).map((a) => `
                <tr>
                  <td class="mono muted">${fmtDateTime(a.ts)}</td>
                  <td>${severityBadge(a.severity)}</td>
                  <td>${esc(a.rule_name || a.kind)}</td>
                  <td class="mono">${esc(a.client)}</td>
                  <td class="mono">${esc(a.target)}</td>
                  <td>${esc(a.detail)}</td>
                </tr>
              `).join("") || `<tr><td colspan="6" class="muted">Aucune alerte sur la période</td></tr>`}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderFilter() {
    if (!state.configData) return `<div class="card muted">Chargement de la configuration…</div>`;
    const f = state.configData.config.filter;
    const st = state.status;
    return `
      <div class="toolbar">
        <button class="btn btn-primary" id="btn-update-lists" ${state.listUpdateBusy ? "disabled" : ""}>
          ${state.listUpdateBusy ? "Téléchargement…" : "Mettre à jour les listes"}
        </button>
        <button class="btn" id="btn-reload-filter">Recharger le filtrage</button>
        <span class="pill" style="margin-left:auto;">${fmtNum(st?.filter_domains || 0)} domaines actifs</span>
      </div>

      <div class="grid-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Listes de blocage</h3></div>
          ${(f.lists || []).map((l, idx) => `
            <div class="switch-row">
              <div>
                <div><b>${esc(l.name)}</b> <span class="badge muted">${esc(l.category)}</span></div>
                <div class="muted small mono">${esc(l.url)}</div>
              </div>
              <input type="checkbox" data-list-idx="${idx}" ${l.enabled ? "checked" : ""}>
            </div>
          `).join("") || `<div class="muted small">Aucune liste configurée.</div>`}
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Options &amp; Listes manuelles</h3></div>
          <div class="switch-row">
            <span>Filtrage activé</span>
            <input type="checkbox" id="flt-enabled" ${f.enabled ? "checked" : ""}>
          </div>
          <div class="field" style="margin-top:10px;">
            <label>Domaines bloqués manuellement (un par ligne)</label>
            <textarea class="input code" style="min-height:90px;" id="flt-block">${esc((f.block_domains || []).join("\n"))}</textarea>
          </div>
          <div class="field" style="margin-top:10px;">
            <label>Domaines autorisés / exceptions (un par ligne)</label>
            <textarea class="input code" style="min-height:90px;" id="flt-allow">${esc((f.allow_domains || []).join("\n"))}</textarea>
          </div>
          <div class="field" style="margin-top:10px;">
            <label>Extensions bloquées (séparées par des virgules)</label>
            <input class="input" id="flt-ext" value="${esc((f.blocked_extensions || []).join(", "))}">
          </div>
          <div style="margin-top:12px;">
            <button class="btn btn-primary" id="btn-save-filter">Enregistrer et appliquer</button>
          </div>
        </div>
      </div>
    `;
  }

  function renderRules() {
    if (!state.rulesData) return `<div class="card muted">Chargement des règles…</div>`;
    const rd = state.rulesData;
    return `
      <div class="toolbar">
        <button class="btn btn-primary" id="btn-save-rules">Enregistrer et recharger</button>
        <button class="btn" id="btn-reload-rules">Recharger depuis le disque</button>
        <span class="muted small mono" style="margin-left:auto;">${esc(rd.path || "")}</span>
      </div>
      ${rd.error ? `<div class="banner">Erreur de syntaxe : ${esc(rd.error)}</div>` : ""}
      <div class="grid-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Fichier TOML</h3></div>
          <textarea id="rules-editor" class="input code" spellcheck="false">${esc(rd.content || "")}</textarea>
        </div>
        <div class="card">
          <div class="card-header"><h3 class="card-title">Règles analysées (${(rd.rules || []).length})</h3></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Nom</th><th>Gravité</th><th>État</th></tr></thead>
              <tbody>
                ${(rd.rules || []).map((r) => `
                  <tr>
                    <td class="mono">${esc(r.id)}</td>
                    <td>${esc(r.name)}</td>
                    <td>${esc(r.severity)}</td>
                    <td>${r.enabled ? `<span class="badge ok">Active</span>` : `<span class="badge muted">Inactive</span>`}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4" class="muted">Aucune règle</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }

  function renderSettings() {
    if (!state.configData) return `<div class="card muted">Chargement de la configuration…</div>`;
    const cd = state.configData;
    const c = cd.config;
    return `
      ${cd.restart_needed ? `<div class="banner">Certains paramètres modifiés (adresses d'écoute, TLS ou mode) nécessitent un redémarrage de <code>ferrox-web</code>.</div>` : ""}
      <div class="grid-2">
        <div class="card">
          <div class="card-header"><h3 class="card-title">Proxy &amp; DNS</h3></div>
          <div class="form-grid">
            <div class="field"><label>Proxy activé</label><input type="checkbox" id="cfg-proxy-en" ${c.proxy.enabled ? "checked" : ""}></div>
            <div class="field"><label>Écoute Proxy</label><input class="input" id="cfg-proxy-listen" value="${esc(c.proxy.listen)}"></div>
            <div class="field"><label>Transparent HTTP</label><input class="input" id="cfg-tr-http" value="${esc(c.proxy.transparent_http || "")}"></div>
            <div class="field"><label>Transparent HTTPS</label><input class="input" id="cfg-tr-https" value="${esc(c.proxy.transparent_https || "")}"></div>
            <div class="field"><label>DNS activé</label><input type="checkbox" id="cfg-dns-en" ${c.dns.enabled ? "checked" : ""}></div>
            <div class="field"><label>Écoute DNS</label><input class="input" id="cfg-dns-listen" value="${esc(c.dns.listen)}"></div>
            <div class="field"><label>Résolveurs amont (virgules)</label><input class="input" id="cfg-dns-up" value="${esc((c.dns.upstreams || []).join(", "))}"></div>
            <div class="field"><label>Réseaux autorisés Proxy (virgules)</label><input class="input" id="cfg-proxy-allow" value="${esc((c.proxy.allow || []).join(", "))}"></div>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Interception TLS, CA &amp; PAC</h3></div>
          <div class="switch-row">
            <span>Interception TLS (MITM)</span>
            <input type="checkbox" id="cfg-tls-mitm" ${c.tls.mitm ? "checked" : ""}>
          </div>
          <div class="field" style="margin-top:8px;">
            <label>Validité CA (jours)</label>
            <input class="input" type="number" id="cfg-tls-days" value="${c.tls.ca_validity_days}">
          </div>
          <div class="muted small" style="margin:10px 0;">
            Certificat CA : <span class="mono">${esc(cd.ca_path)}</span> (${cd.ca_exists ? "présent" : "absent"})
          </div>
          <div class="toolbar">
            <button class="btn btn-sm" id="btn-ca-gen">Générer la CA</button>
            <button class="btn btn-sm btn-danger" id="btn-ca-renew">Régénérer la CA</button>
            <a class="btn btn-sm" href="/api/v1/ca/download">Télécharger CA (.pem)</a>
            <a class="btn btn-sm" href="/api/v1/pac">Télécharger proxy.pac</a>
          </div>
        </div>

        <div class="card">
          <div class="card-header"><h3 class="card-title">Détection &amp; Journaux</h3></div>
          <div class="form-grid">
            <div class="field"><label>Seuil CV balise C2</label><input class="input" type="number" step="0.01" id="cfg-det-cv" value="${c.detect.beacon_cv_max}"></div>
            <div class="field"><label>Min. occurrences balise</label><input class="input" type="number" id="cfg-det-min" value="${c.detect.beacon_min_count}"></div>
            <div class="field"><label>Exfiltration (Mo)</label><input class="input" type="number" id="cfg-det-mb" value="${c.detect.exfil_single_mb}"></div>
            <div class="field"><label>Rétention journaux (jours)</label><input class="input" type="number" id="cfg-log-ret" value="${c.log.retention_days}"></div>
            <div class="field"><label>Dossier journaux</label><input class="input" id="cfg-log-dir" value="${esc(c.log.dir || "")}"></div>
            <div class="field"><label>Jeton API Bearer</label><input class="input" type="password" id="cfg-api-tok" value="${esc(c.api.token || "")}"></div>
          </div>
        </div>
      </div>

      <div class="toolbar">
        <button class="btn btn-primary" id="btn-save-settings">Enregistrer la configuration</button>
        <span class="muted small mono">${esc(cd.config_file)}</span>
      </div>
    `;
  }

  function bindViewEvents() {
    document.querySelectorAll("[data-jump]").forEach((b) =>
      b.addEventListener("click", () => switchPage(b.dataset.jump))
    );
    if (state.page === "traffic") {
      $("tr-q")?.addEventListener("input", (e) => { state.trafficFilter.q = e.target.value; render(); });
      $("tr-act")?.addEventListener("change", (e) => { state.trafficFilter.action = e.target.value; render(); });
      $("exp-tr-csv")?.addEventListener("click", () => exportData("traffic", "csv"));
      $("exp-tr-json")?.addEventListener("click", () => exportData("traffic", "json"));
    } else if (state.page === "dns") {
      $("dns-q")?.addEventListener("input", (e) => { state.dnsFilter.q = e.target.value; render(); });
      $("dns-act")?.addEventListener("change", (e) => { state.dnsFilter.action = e.target.value; render(); });
      $("exp-dns-csv")?.addEventListener("click", () => exportData("dns", "csv"));
      $("exp-dns-json")?.addEventListener("click", () => exportData("dns", "json"));
    } else if (state.page === "alerts") {
      $("al-q")?.addEventListener("input", (e) => { state.alertsFilter.q = e.target.value; render(); });
      $("al-sev")?.addEventListener("change", (e) => { state.alertsFilter.severity = e.target.value; render(); });
      $("exp-al-csv")?.addEventListener("click", () => exportData("alerts", "csv"));
      $("exp-al-json")?.addEventListener("click", () => exportData("alerts", "json"));
    } else if (state.page === "history") {
      document.querySelectorAll("[data-range]").forEach((b) =>
        b.addEventListener("click", () => { state.historyRange = b.dataset.range; loadHistory(); })
      );
      $("hist-refresh")?.addEventListener("click", loadHistory);
    } else if (state.page === "filter") {
      $("btn-update-lists")?.addEventListener("click", async () => {
        state.listUpdateBusy = true; render();
        try {
          const r = await api("/api/v1/filter/update-lists", { method: "POST" });
          toast(`Listes mises à jour : ${fmtNum(r.total_domains)} domaines`);
          await poll();
        } catch (e) { toast(e.message, "err"); }
        finally { state.listUpdateBusy = false; render(); }
      });
      $("btn-reload-filter")?.addEventListener("click", async () => {
        try {
          const r = await api("/api/v1/filter/reload", { method: "POST" });
          toast(`Filtrage rechargé : ${fmtNum(r.total_domains)} domaines`);
          await poll();
        } catch (e) { toast(e.message, "err"); }
      });
      $("btn-save-filter")?.addEventListener("click", async () => {
        const next = structuredClone(state.configData.config);
        next.filter.enabled = $("flt-enabled").checked;
        document.querySelectorAll("[data-list-idx]").forEach((cb) => {
          next.filter.lists[Number(cb.dataset.listIdx)].enabled = cb.checked;
        });
        const lines = (v) => v.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
        next.filter.block_domains = lines($("flt-block").value);
        next.filter.allow_domains = lines($("flt-allow").value);
        next.filter.blocked_extensions = $("flt-ext").value.split(",").map((s) => s.trim()).filter(Boolean);
        await saveConfig(next);
      });
    } else if (state.page === "rules") {
      $("btn-save-rules")?.addEventListener("click", async () => {
        try {
          const content = $("rules-editor").value;
          const r = await api("/api/v1/rules", { method: "PUT", body: JSON.stringify({ content }) });
          toast(`Règles enregistrées (${r.enabled} actives)`);
          await loadRules();
        } catch (e) { toast(e.message, "err"); }
      });
      $("btn-reload-rules")?.addEventListener("click", loadRules);
    } else if (state.page === "settings") {
      $("btn-ca-gen")?.addEventListener("click", async () => {
        try {
          await api("/api/v1/ca/generate", { method: "POST" });
          toast("Autorité de certification prête");
          await loadConfig();
        } catch (e) { toast(e.message, "err"); }
      });
      $("btn-ca-renew")?.addEventListener("click", async () => {
        if (!confirm("Régénérer la CA invalidera l'ancienne sur les postes clients. Continuer ?")) return;
        try {
          await api("/api/v1/ca/renew", { method: "POST" });
          toast("CA régénérée");
          await loadConfig();
        } catch (e) { toast(e.message, "err"); }
      });
      $("btn-save-settings")?.addEventListener("click", async () => {
        const next = structuredClone(state.configData.config);
        const csv = (v) => v.split(",").map((s) => s.trim()).filter(Boolean);
        next.proxy.enabled = $("cfg-proxy-en").checked;
        next.proxy.listen = $("cfg-proxy-listen").value.trim();
        next.proxy.transparent_http = $("cfg-tr-http").value.trim() || null;
        next.proxy.transparent_https = $("cfg-tr-https").value.trim() || null;
        next.proxy.allow = csv($("cfg-proxy-allow").value);
        next.dns.enabled = $("cfg-dns-en").checked;
        next.dns.listen = $("cfg-dns-listen").value.trim();
        next.dns.upstreams = csv($("cfg-dns-up").value);
        next.tls.mitm = $("cfg-tls-mitm").checked;
        next.tls.ca_validity_days = Number($("cfg-tls-days").value) || 365;
        next.detect.beacon_cv_max = Number($("cfg-det-cv").value) || 0.15;
        next.detect.beacon_min_count = Number($("cfg-det-min").value) || 6;
        next.detect.exfil_single_mb = Number($("cfg-det-mb").value) || 50;
        next.log.retention_days = Number($("cfg-log-ret").value) || 30;
        next.log.dir = $("cfg-log-dir").value.trim() || null;
        next.api.token = $("cfg-api-tok").value.trim() || null;
        await saveConfig(next);
      });
    }
  }

  async function saveConfig(next) {
    try {
      const r = await api("/api/v1/config", { method: "PUT", body: JSON.stringify(next) });
      toast(r.restart_needed ? "Enregistré (redémarrage requis pour certains ports/TLS)" : "Configuration enregistrée et appliquée");
      await loadConfig();
      await poll();
    } catch (e) { toast(e.message, "err"); }
  }

  function render() {
    const meta = PAGES[state.page];
    $("page-title").textContent = meta.title;
    $("page-subtitle").textContent = meta.sub;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === state.page));

    const view = $("view");
    const activeId = document.activeElement?.id;
    const selStart = document.activeElement?.selectionStart;
    if (state.page === "overview") view.innerHTML = renderOverview();
    else if (state.page === "traffic") view.innerHTML = renderTraffic();
    else if (state.page === "dns") view.innerHTML = renderDns();
    else if (state.page === "alerts") view.innerHTML = renderAlerts();
    else if (state.page === "history") view.innerHTML = renderHistory();
    else if (state.page === "filter") view.innerHTML = renderFilter();
    else if (state.page === "rules") view.innerHTML = renderRules();
    else if (state.page === "settings") view.innerHTML = renderSettings();

    bindViewEvents();
    applyIcons();
    if (activeId && $(activeId) && ["tr-q", "dns-q", "al-q"].includes(activeId)) {
      const el = $(activeId);
      el.focus();
      if (typeof selStart === "number") el.setSelectionRange(selStart, selStart);
    }
  }

  async function loadHistory() {
    const map = { "1h": [1, 1], "24h": [24, 30], "7j": [168, 360], "30j": [720, 1440] };
    const [hours, step] = map[state.historyRange] || [24, 30];
    try {
      const [s, alerts] = await Promise.all([
        api(`/api/v1/history/series?hours=${hours}&step=${step}`),
        api(`/api/v1/history/alerts?limit=200`),
      ]);
      state.historyData = { series: s.series, totals: s.totals, alerts };
    } catch (e) {
      state.historyData = { error: e.message };
    }
    if (state.page === "history") render();
  }

  async function loadConfig() {
    try {
      state.configData = await api("/api/v1/config");
    } catch (e) { toast(e.message, "err"); }
    if (state.page === "filter" || state.page === "settings") render();
  }

  async function loadRules() {
    try {
      state.rulesData = await api("/api/v1/rules");
    } catch (e) { toast(e.message, "err"); }
    if (state.page === "rules") render();
  }

  async function poll() {
    if (state.paused) return;
    try {
      const [snap, st] = await Promise.all([
        api("/api/v1/snapshot?recent=250&alerts=200&series=60&top=10"),
        api("/api/v1/status"),
      ]);
      if (state.prevTotals) {
        state.rateUp = Math.max(0, snap.totals.live_bytes_up - state.prevTotals.live_bytes_up);
        state.rateDown = Math.max(0, snap.totals.live_bytes_down - state.prevTotals.live_bytes_down);
      }
      state.prevTotals = snap.totals;
      state.snapshot = snap;
      state.status = st;

      $("version-label").textContent = `v${st.version || "0.2.0"}`;
      $("uptime-pill").textContent = `Démarré depuis ${fmtUptime(snap.uptime_s)}`;
      $("nav-alerts-count").textContent = fmtNum(snap.totals.alerts);
      $("status-dot").className = "live-dot ok";
      $("status-dot-wrap").className = "live-dot-wrap";
      $("status-label").textContent = "En direct";
      $("status-sub").textContent = "";

      if (["overview", "traffic", "dns", "alerts"].includes(state.page)) render();
    } catch {
      $("status-dot").className = "live-dot danger";
      $("status-dot-wrap").className = "live-dot-wrap danger";
      $("status-label").textContent = "Hors ligne";
      $("status-sub").textContent = "Reconnexion…";
    }
  }

  function switchPage(page) {
    if (!PAGES[page]) return;
    state.page = page;
    if (page === "history") loadHistory();
    else if (page === "filter" || page === "settings") loadConfig();
    else if (page === "rules") loadRules();
    render();
  }

  document.querySelectorAll(".nav-item").forEach((b) =>
    b.addEventListener("click", () => switchPage(b.dataset.page))
  );

  $("btn-pause").addEventListener("click", () => {
    state.paused = !state.paused;
    $("status-label").textContent = state.paused ? "En pause" : "En direct";
    $("status-sub").textContent = state.paused ? "Ctrl+P pour reprendre" : "";
    $("status-dot").className = `live-dot ${state.paused ? "warn" : "ok"}`;
    $("status-dot-wrap").className = `live-dot-wrap ${state.paused ? "warn" : ""}`;
  });

  $("btn-theme").addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("ferrox_theme", state.theme);
    $("theme-ico").setAttribute("data-ico", state.theme === "dark" ? "sun" : "moon");
    applyIcons();
  });

  $("global-search")?.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const val = e.target.value.trim();
    state.trafficFilter.q = val;
    switchPage("traffic");
  });

  $("token-submit").addEventListener("click", () => {
    state.token = $("token-input").value.trim();
    sessionStorage.setItem("ferrox_token", state.token);
    $("auth-modal").classList.add("hidden");
    poll();
  });

  window.addEventListener("keydown", (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    const order = ["overview", "traffic", "dns", "alerts", "history", "filter", "rules", "settings"];
    const idx = Number(e.key) - 1;
    if (idx >= 0 && idx < order.length) { e.preventDefault(); switchPage(order[idx]); }
    else if (e.key.toLowerCase() === "t") { e.preventDefault(); $("btn-theme").click(); }
    else if (e.key.toLowerCase() === "p") { e.preventDefault(); $("btn-pause").click(); }
  });

  render();
  poll();
  setInterval(poll, 1000);
})();
