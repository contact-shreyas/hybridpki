/* HybridPKI console: talks only to this service's own REST API. */
(function () {
  const { esc, fmt } = Viz;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

  // ---------------------------------------------------------------- helpers
  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { "content-type": "application/json" }, ...opts });
    const text = await res.text();
    let body;
    try { body = text ? JSON.parse(text) : null; } catch { body = text; }
    if (!res.ok) {
      const detail = body && body.detail ? (Array.isArray(body.detail) ? body.detail.map((d) => d.msg).join("; ") : body.detail) : res.statusText;
      throw new Error(detail);
    }
    return body;
  }
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(t._h);
    t._h = setTimeout(() => t.classList.remove("show"), 3200);
  }
  function download(name, text) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" }));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const ALG = { "id-ecPublicKey": "ECDSA P-256", rsaEncryption: "RSA" };
  const alg = (a) => ALG[a] || a;
  const shortSubj = (t) => String(t || "").replace(/O=[^,]+,CN=/g, "").replace(/id-ecPublicKey/g, "ECDSA P-256");
  const cn = (subject) => { const m = /CN=([^,]+)/.exec(subject || ""); return m ? m[1] : subject; };
  const day = (iso) => (iso ? new Date(iso).toISOString().slice(0, 10) : "–");
  const daysLeft = (iso) => Math.floor((new Date(iso) - Date.now()) / 86400000);
  const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const famPill = (f) => (f === "pqc" ? '<span class="pill pq">post-quantum</span>' : '<span class="pill">classical</span>');
  const STATUS = {
    valid: { cls: "good", icon: "✓", label: "Valid" },
    revoked: { cls: "critical", icon: "✕", label: "Revoked" },
    superseded: { cls: "neutral", icon: "↻", label: "Superseded" },
  };
  const chip = (s) => { const x = STATUS[s] || { cls: "neutral", icon: "", label: s }; return `<span class="chip c-${x.cls}"><span class="ico" aria-hidden="true">${x.icon}</span>${esc(x.label)}</span>`; };
  const EVENT = { issued: ["accent", "+", "Issued"], renewed: ["neutral", "↻", "Renewed"], revoked: ["critical", "✕", "Revoked"] };
  const eventItem = (e) => {
    const [cls, icon, label] = EVENT[e.kind] || ["neutral", "•", e.kind];
    return `<li><time>${esc(when(e.at))}</time><span class="chip c-${cls}"><span class="ico" aria-hidden="true">${icon}</span>${esc(label)}</span>
      <span>${famPill(e.family)} ${esc(shortSubj(e.detail))}${e.serial ? ` <code>${esc(e.serial)}</code>` : ""}</span></li>`;
  };

  // ---------------------------------------------------------------- theme + tabs
  const root = document.documentElement;
  try { const t = localStorage.getItem("hpki-theme"); if (t) root.dataset.theme = t; } catch {}
  $("#theme").addEventListener("click", () => {
    const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("hpki-theme", root.dataset.theme); } catch {}
  });

  const loaders = {};
  function show(view) {
    if (!loaders[view]) view = "overview";
    $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.view === view)));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + view));
    if (location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
    loaders[view]().catch((e) => toast("Error: " + e.message));
  }
  $$(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
  document.addEventListener("click", (e) => {
    const g = e.target.closest("[data-goto]");
    if (g) { e.preventDefault(); show(g.dataset.goto); }
    if (e.target.closest("[data-refresh]")) show("overview");
    if (e.target.closest("[data-close]")) $("#dlg").close();
  });
  function segControl(id, onChange) {
    const c = $(id);
    c.addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      $$("button", c).forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      onChange(b.dataset.v);
    });
    return () => $('button[aria-pressed="true"]', c).dataset.v;
  }

  // ---------------------------------------------------------------- overview
  loaders.overview = async () => {
    const [health, stats, ca, events] = await Promise.all([api("/health"), api("/api/stats"), api("/api/ca"), api("/api/events?limit=8")]);
    $("#ov-openssl").textContent = "· " + health.openssl.split(" (")[0];
    const valid = stats.by_status.valid || 0;
    const pqcValid = (stats.by_family.pqc || {}).valid || 0;
    const share = stats.pqc_share_of_valid;
    $("#ov-hero").innerHTML = share == null ? "–" : `${share}<small>%</small>`;
    $("#ov-meter").style.width = (share || 0) + "%";
    $("#ov-hero-sub").textContent = valid
      ? `${pqcValid} of ${valid} valid certificates use ML-DSA-65; ${valid - pqcValid} still rely on ECDSA, which a quantum computer would break.`
      : "No valid certificates yet. Issue one to get started.";

    const tiles = [
      ["Issued", stats.total, "all time"],
      ["Valid", valid, `${stats.by_profile.server || 0} server · ${stats.by_profile.client || 0} client`],
      ["Revoked", stats.by_status.revoked || 0, "listed on the CRLs"],
      ["Superseded", stats.by_status.superseded || 0, "replaced by renewal"],
      ["Expiring soon", stats.expiring_soon, `within ${stats.expiring_window_days} days${stats.expired ? ` · ${stats.expired} expired` : ""}`],
    ];
    $("#ov-tiles").innerHTML = tiles.map(([l, v, s]) => `<div class="card tile"><div class="label">${l}</div><div class="value">${fmt.format(v)}</div><div class="sub">${esc(s)}</div></div>`).join("");

    Viz.segbar($("#ov-status"), [
      { label: "Valid", value: valid, cls: "good", icon: "✓" },
      { label: "Superseded", value: stats.by_status.superseded || 0, cls: "neutral", icon: "↻" },
      { label: "Revoked", value: stats.by_status.revoked || 0, cls: "critical", icon: "✕" },
    ], { empty: "No certificates issued yet" });
    Viz.segbar($("#ov-family"), [
      { label: "Post-quantum (ML-DSA-65)", value: pqcValid, cls: "series-1" },
      { label: "Classical (ECDSA P-256)", value: (stats.by_family.classical || {}).valid || 0, cls: "series-2" },
    ], { empty: "No valid certificates" });

    $("#ov-tree").innerHTML = Object.entries(ca).map(([fam, c]) => `
      <div class="tree">
        <div class="row"><h3>${fam === "pqc" ? "Post-quantum family" : "Classical family"}</h3>${famPill(fam)}</div>
        ${["root", "intermediate"].map((k, i) => `
          <div class="node ${i ? "indent" : ""}">
            <div class="row"><strong>${esc(cn(c[k].subject))}</strong><span class="pill ${c.quantum_safe ? "pq" : ""}">${esc(alg(c[k].public_key_alg))}</span></div>
            <div class="hint">${k === "root" ? "Self-signed root" : "Issuing CA, pathlen 0"} · expires ${day(c[k].not_after)} · ${fmt.format(c[k].cert_size_der)} B DER · serial <code>${esc(c[k].serial)}</code></div>
          </div>`).join("")}
      </div>`).join("");
    $("#ov-activity").innerHTML = events.length ? events.map(eventItem).join("") : '<li class="empty-state">No activity yet.</li>';
  };

  // ---------------------------------------------------------------- certificates
  let certs = [];
  const famFilter = segControl("#cf-family", () => renderCerts());
  const statusFilter = segControl("#cf-status", () => renderCerts());
  $("#cf-search").addEventListener("input", () => renderCerts());
  loaders.certs = async () => { certs = await api("/certs"); renderCerts(); };
  function renderCerts() {
    const q = $("#cf-search").value.trim().toLowerCase();
    const f = famFilter(), s = statusFilter();
    const rows = certs.filter((c) => (!f || c.family === f) && (!s || c.status === s) &&
      (!q || [c.subject, c.serial, ...c.sans].join(" ").toLowerCase().includes(q)));
    $("#cf-count").textContent = `${rows.length} of ${certs.length}`;
    $("#cert-rows").innerHTML = rows.length ? rows.map((c) => {
      const left = daysLeft(c.not_after);
      return `<tr>
        <td><strong>${esc(cn(c.subject))}</strong><span class="sub"><code>${esc(c.serial)}</code>${c.sans.length ? " · " + esc(c.sans.join(", ")) : ""}</span></td>
        <td>${famPill(c.family)}</td>
        <td>${esc(c.profile)}</td>
        <td>${esc(alg(c.public_key_alg))}</td>
        <td>${day(c.not_after)}<span class="sub">${c.status === "valid" ? (left < 0 ? "expired" : `${left} days left`) : ""}</span></td>
        <td>${chip(c.status)}${c.replaced_by ? `<span class="sub">→ <code>${esc(c.replaced_by)}</code></span>` : ""}${c.revocation_reason && c.status === "revoked" ? `<span class="sub">${esc(c.revocation_reason)}</span>` : ""}</td>
        <td class="num"><div class="row" style="justify-content:flex-end">
          <button class="btn sm" data-act="view" data-s="${esc(c.serial)}">View</button>
          ${c.status === "valid" ? `<button class="btn sm" data-act="renew" data-s="${esc(c.serial)}">Renew</button><button class="btn sm danger" data-act="revoke" data-s="${esc(c.serial)}">Revoke</button>` : ""}
        </div></td></tr>`;
    }).join("") : `<tr><td colspan="7" class="empty-state">No certificates match.</td></tr>`;
  }
  $("#cert-rows").addEventListener("click", async (e) => {
    const b = e.target.closest("button[data-act]");
    if (!b) return;
    const serial = b.dataset.s;
    try {
      if (b.dataset.act === "view") return viewCert(serial);
      if (b.dataset.act === "renew") {
        if (!confirm(`Renew ${serial}? The current certificate will be revoked as "superseded".`)) return;
        const n = await api(`/certs/${serial}/renew`, { method: "POST", body: JSON.stringify({ days: 90 }) });
        toast(`Renewed: new serial ${n.serial}`);
        loaders.certs();
      }
      if (b.dataset.act === "revoke") revokeDialog(serial);
    } catch (err) { toast("Error: " + err.message); }
  });
  async function viewCert(serial) {
    const c = await api(`/certs/${serial}?pem=true`);
    $("#dlg-title").textContent = cn(c.subject);
    $("#dlg-body").innerHTML = `
      <dl class="kv">
        <dt>Serial</dt><dd><code>${esc(c.serial)}</code></dd>
        <dt>Subject</dt><dd>${esc(c.subject)}</dd>
        <dt>Family</dt><dd>${famPill(c.family)} ${esc(c.profile)} certificate</dd>
        <dt>Key / signature</dt><dd>${esc(alg(c.public_key_alg))} / ${esc(c.signature_alg)}</dd>
        <dt>Valid</dt><dd>${day(c.not_before)} → ${day(c.not_after)}</dd>
        <dt>SANs</dt><dd>${esc(c.sans.join(", ") || "–")}</dd>
        <dt>Status</dt><dd>${chip(c.status)} ${c.revocation_reason ? esc(c.revocation_reason) : ""}</dd>
      </dl>
      <h3 class="mt">Certificate (PEM, ${fmt.format(c.cert_pem.length)} chars)</h3><pre class="pem mt">${esc(c.cert_pem)}</pre>`;
    $("#dlg-foot").innerHTML = `<button class="btn" id="dl-cert">Download .pem</button><button class="btn primary" data-close>Close</button>`;
    $("#dl-cert").onclick = () => download(`${c.serial}.pem`, c.cert_pem);
    $("#dlg").showModal();
  }
  function revokeDialog(serial) {
    $("#dlg-title").textContent = "Revoke certificate";
    $("#dlg-body").innerHTML = `<p>Revoke <code>${esc(serial)}</code>? It is added to the issuing CA's CRL immediately. Servers that check the CRL (like the nginx lab after a reload) will reject it.</p>
      <label class="field mt">Reason <select id="rv-reason">
        ${["keyCompromise", "affiliationChanged", "superseded", "cessationOfOperation", "CACompromise", "unspecified"].map((r) => `<option>${r}</option>`).join("")}
      </select></label>`;
    $("#dlg-foot").innerHTML = `<button class="btn" data-close>Cancel</button><button class="btn primary" id="rv-go">Revoke</button>`;
    $("#rv-go").onclick = async () => {
      try {
        await api(`/certs/${serial}/revoke`, { method: "POST", body: JSON.stringify({ reason: $("#rv-reason").value }) });
        $("#dlg").close();
        toast(`Revoked ${serial}`);
        loaders.certs();
      } catch (err) { toast("Error: " + err.message); }
    };
    $("#dlg").showModal();
  }

  // ---------------------------------------------------------------- issue
  loaders.issue = async () => {};
  const issueMode = segControl("#issue-mode", (v) => { $("#f-csr").hidden = v !== "csr"; $("#f-cn").hidden = v === "csr"; });
  $("#issue-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    const body = {
      family: f.get("family"), profile: f.get("profile"), days: Number(f.get("days")),
      sans: f.get("sans").split(",").map((s) => s.trim()).filter(Boolean),
    };
    if (issueMode() === "csr") body.csr_pem = f.get("csr_pem"); else body.common_name = f.get("common_name").trim();
    $("#issue-btn").disabled = true;
    $("#issue-msg").textContent = "Signing…";
    try {
      const c = await api("/certs", { method: "POST", body: JSON.stringify(body) });
      $("#issue-msg").textContent = "";
      renderIssued(c);
      toast(`Issued ${c.serial}`);
    } catch (err) {
      $("#issue-msg").textContent = err.message;
    } finally { $("#issue-btn").disabled = false; }
  });
  function renderIssued(c) {
    const r = $("#issue-result");
    r.innerHTML = `
      <div class="card-head"><h2>Issued ${chip(c.status)}</h2>${famPill(c.family)}</div>
      <dl class="kv">
        <dt>Serial</dt><dd><code>${esc(c.serial)}</code></dd><dt>Subject</dt><dd>${esc(c.subject)}</dd>
        <dt>Algorithm</dt><dd>${esc(alg(c.public_key_alg))} signed with ${esc(c.signature_alg)}</dd>
        <dt>Valid until</dt><dd>${day(c.not_after)}</dd><dt>SANs</dt><dd>${esc(c.sans.join(", ") || "–")}</dd>
      </dl>
      <div class="row mt">
        <button class="btn sm" data-dl="cert">Certificate</button><button class="btn sm" data-dl="chain">Chain</button>
        ${c.key_pem ? '<button class="btn sm" data-dl="key">Private key</button>' : ""}
      </div>
      ${c.key_pem ? '<p class="hint">⚠ The private key was generated by the server and is shown once. It is not stored in the inventory. Use the CSR flow for real keys.</p>' : ""}
      <h3 class="mt">Certificate</h3><pre class="pem mt">${esc(c.cert_pem)}</pre>`;
    r.onclick = (e) => {
      const b = e.target.closest("[data-dl]");
      if (!b) return;
      const k = b.dataset.dl;
      download(`${c.serial}.${k === "key" ? "key" : k === "chain" ? "chain.pem" : "pem"}`, k === "key" ? c.key_pem : k === "chain" ? c.cert_pem + c.chain_pem : c.cert_pem);
    };
  }

  // ---------------------------------------------------------------- revocation
  loaders.crl = async () => {
    const fams = ["pqc", "classical"];
    const data = await Promise.all(fams.map((f) => api(`/crl/${f}/entries`)));
    $("#crl-cards").innerHTML = data.map((d) => `
      <div class="card">
        <div class="card-head"><h2>${d.family === "pqc" ? "Post-quantum" : "Classical"} issuing CA</h2>${famPill(d.family)}</div>
        <dl class="kv">
          <dt>Issuer</dt><dd>${esc(cn(d.issuer))}</dd><dt>Signed with</dt><dd>${esc(d.signature_algorithm)}</dd>
          <dt>CRL number</dt><dd><code>${esc(d.crl_number || "–")}</code></dd>
          <dt>Last update</dt><dd>${esc(d.last_update || "–")}</dd><dt>Next update</dt><dd>${esc(d.next_update || "–")}</dd>
          <dt>Size</dt><dd>${fmt.format(d.size_bytes)} bytes (PEM)</dd>
        </dl>
        <div class="row mt"><a class="btn sm" href="/crl/${d.family}" download="${d.family}-issuing.crl.pem">Download CRL</a><a class="btn sm" href="/crl/${d.family}/root" download="${d.family}-root.crl.pem">Root CRL</a><a class="btn sm" href="/ca/${d.family}/chain" download="${d.family}-chain.pem">CA chain</a></div>
        <div class="table-wrap mt"><table>
          <thead><tr><th>Serial</th><th>Revoked</th><th>Reason</th></tr></thead>
          <tbody>${d.entries.length ? d.entries.map((e) => `<tr><td><code>${esc(e.serial)}</code></td><td>${esc(e.revoked_at || "")}</td><td>${esc(e.reason)}</td></tr>`).join("") : '<tr><td colspan="3" class="empty-state">No revoked certificates.</td></tr>'}</tbody>
        </table></div>
      </div>`).join("");
  };

  // ---------------------------------------------------------------- lab & benchmark
  $("#lab-refresh").addEventListener("click", () => loadLab());
  loaders.lab = async () => { await Promise.all([loadLab(), loadBench()]); };
  async function loadLab() {
    $("#lab-cards").innerHTML = '<div class="card loading">Running live handshakes…</div>';
    const lab = await api("/api/lab");
    if (!lab.available) {
      $("#lab-cards").innerHTML = `<div class="card span-2"><h2>Lab not connected</h2><p class="hint">${esc(lab.reason)}. Start it with <code>docker compose up -d --wait api lab</code>.</p></div>`;
      return;
    }
    $("#lab-cards").innerHTML = lab.endpoints.map((e) => {
      if (!e.reachable) return `<div class="card"><div class="card-head"><h2>${esc(e.label)}</h2><span class="chip c-critical"><span class="ico">✕</span>Unreachable</span></div><p class="hint">${esc(e.error || "")}</p></div>`;
      const pq = /MLKEM/i.test(e.key_exchange || "");
      const pqSig = /mldsa/i.test(e.server_signature || "");
      const http = e.client_auth_http_status;
      const auth = http === 200 ? '<span class="chip c-good"><span class="ico">✓</span>Client certificate accepted (HTTP 200)</span>'
        : http === 400 ? '<span class="chip c-critical"><span class="ico">✕</span>Client certificate rejected (HTTP 400): revoked or invalid</span>'
        : `<span class="chip c-neutral">HTTP ${esc(http ?? "n/a")}</span>`;
      return `<div class="card">
        <div class="card-head"><h2>${esc(e.label)}</h2><span class="chip c-good"><span class="ico">✓</span>Live</span></div>
        <dl class="kv">
          <dt>Endpoint</dt><dd><code>${esc(e.endpoint)}</code></dd>
          <dt>Protocol</dt><dd>${esc(e.protocol)} · ${esc(e.cipher)}</dd>
          <dt>Key exchange</dt><dd><span class="pill ${pq ? "pq" : ""}">${esc(e.key_exchange || "?")}</span> ${pq ? "hybrid ML-KEM" : "classical ECDH"}</dd>
          <dt>Server signature</dt><dd><span class="pill ${pqSig ? "pq" : ""}">${esc(e.server_signature || "?")}</span></dd>
          <dt>Server cert</dt><dd>${esc(e.peer_certificate || "")} · ${esc(e.verification || "")}</dd>
          <dt>Handshake</dt><dd>${esc(e.handshake_ms)} ms <span class="hint">(incl. process start)</span></dd>
          <dt>mTLS client</dt><dd>${auth}<br><span class="hint">demo client <code>${esc(e.client_serial || "")}</code></span></dd>
        </dl></div>`;
    }).join("");
  }
  async function loadBench() {
    const b = await api("/api/bench");
    if (!b.available) { $("#bench-charts").innerHTML = '<div class="card">Run <code>make bench</code> to measure.</div>'; return; }
    $("#bench-meta").textContent = `· ${b.openssl.split(" (")[0]} · ${b.platform} · ${day(b.measured_at)}`;
    const algs = b.algorithms;
    const card = (title, sub) => { const d = document.createElement("div"); d.className = "card"; d.innerHTML = `<div class="card-head"><h2>${title}</h2><p>${sub}</p></div><div class="c"></div>`; return d; };
    const charts = [
      ["Signature size", "bytes, smaller is better", "signature_bytes", " B"],
      ["Public key size", "bytes, smaller is better", "public_key_bytes", " B"],
      ["Certificate size", "self-signed, DER bytes", "cert_bytes", " B"],
    ];
    const charts2 = [
      ["Sign", "operations / second, one core", "sign_per_s", "/s"],
      ["Verify", "operations / second, one core", "verify_per_s", "/s"],
    ];
    const box1 = $("#bench-charts"), box2 = $("#bench-charts-2");
    box1.innerHTML = ""; box2.innerHTML = "";
    const add = (box, [title, sub, key, unit]) => {
      const c = card(title, sub); box.appendChild(c);
      Viz.hbar($(".c", c), algs.map((a) => ({ label: a.name, value: a[key], display: fmt.format(a[key]) + unit })), { title, labelWidth: 96 });
    };
    charts.forEach((c) => add(box1, c));
    charts2.forEach((c) => add(box2, c));
    if (b.handshakes.length) {
      const c = card("Full mTLS handshake", "ms per new connection, loopback");
      box2.appendChild(c);
      Viz.hbar($(".c", c), b.handshakes.map((h) => ({ label: h.endpoint.includes("post") ? "ML-DSA + hybrid" : "ECDSA + X25519", value: h.ms,
        display: h.ms.toFixed(2) + " ms", tip: `<b>${esc(h.endpoint)}</b><br>${esc(h.chain)} chain, ${esc(h.key_exchange)}<br>${h.ms.toFixed(2)} ms` })),
        { title: "handshake", labelWidth: 112 });
    }
    $("#bench-table").innerHTML = `<table><thead><tr><th>Algorithm</th><th class="num">Public key (B)</th><th class="num">Signature (B)</th><th class="num">Cert (B)</th><th class="num">Sign/s</th><th class="num">Verify/s</th></tr></thead>
      <tbody>${algs.map((a) => `<tr><td>${esc(a.name)}</td><td class="num">${fmt.format(a.public_key_bytes)}</td><td class="num">${fmt.format(a.signature_bytes)}</td><td class="num">${fmt.format(a.cert_bytes)}</td><td class="num">${fmt.format(a.sign_per_s)}</td><td class="num">${fmt.format(a.verify_per_s)}</td></tr>`).join("")}</tbody></table>`;
  }

  // ---------------------------------------------------------------- activity
  loaders.activity = async () => {
    const ev = await api("/api/events?limit=200");
    $("#activity-list").innerHTML = ev.length ? ev.map(eventItem).join("") : '<li class="empty-state">No activity yet.</li>';
  };

  show((location.hash || "#overview").slice(1));
})();
