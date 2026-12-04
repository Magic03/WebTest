"use strict";

const $ = (id) => document.getElementById(id);

/* ---------------- tabs ---------------- */
$("tabCheck").addEventListener("click", () => switchTab("check"));
$("tabAdmin").addEventListener("click", () => switchTab("admin"));

function switchTab(which) {
  const isAdmin = which === "admin";
  $("viewCheck").classList.toggle("hidden", isAdmin);
  $("viewAdmin").classList.toggle("hidden", !isAdmin);
  $("tabCheck").classList.toggle("active", !isAdmin);
  $("tabAdmin").classList.toggle("active", isAdmin);
  if (isAdmin && getToken()) loadServers();
}

/* ---------------- record types ---------------- */
async function initTypes() {
  try {
    const r = await fetch("/api/record-types");
    const data = await r.json();
    const sel = $("rtype");
    for (const t of data.types) {
      const o = document.createElement("option");
      o.value = o.textContent = t;
      sel.appendChild(o);
    }
  } catch {
    // fallback list
    for (const t of ["A","AAAA","MX","TXT","CNAME","NS","SOA"]) {
      const o = document.createElement("option");
      o.value = o.textContent = t;
      $("rtype").appendChild(o);
    }
  }
}

/* ---------------- DNS check ---------------- */
$("checkForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const domain = $("domain").value.trim();
  const type = $("rtype").value;
  const mode = document.querySelector('input[name=mode]:checked').value;

  hide($("errbox")); hide($("note")); hide($("results"));
  show($("loading"));
  $("btnCheck").disabled = true;

  try {
    const resp = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain, type, mode }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      err($("errbox"), data.detail || `Ошибка сервера (${resp.status})`);
      return;
    }
    renderResults(data);
  } catch (ex) {
    err($("errbox"), "Сетевая ошибка: " + ex.message);
  } finally {
    hide($("loading"));
    $("btnCheck").disabled = false;
  }
});

function renderResults(data) {
  const tbody = $("results").querySelector("tbody");
  tbody.innerHTML = "";

  if (data.note) {
    const n = $("note");
    n.textContent = data.note;
    show(n);
  }

  for (const row of data.results) {
    const tr = document.createElement("tr");

    const tdName = el("td", row.name || "—");
    const tdIp = el("td", row.ip);
    const tdRes = el("td", row.result || "—");
    tdRes.className = "result";

    let cls = "none", label = row.rcode || "?";
    if (row.error) { cls = "err"; label = "Ошибка"; }
    else if (row.rcode === "NOERROR" && row.result && row.result !== "—") { cls = "ok"; label = "NOERROR"; }
    else if (row.rcode === "NXDOMAIN") { cls = "err"; label = "NXDOMAIN"; }
    else if (row.rcode === "NOERROR") { cls = "none"; label = "Нет записей"; }
    const tdStatus = document.createElement("td");
    const badge = el("span", label);
    badge.className = "badge " + cls;
    if (row.error) badge.title = row.error;
    tdStatus.appendChild(badge);

    let timeTxt = "—";
    let timeCls = "";
    if (row.time_ms != null) {
      timeTxt = row.time_ms.toFixed(1) + " мс";
      timeCls = row.time_ms < 50 ? "time-fast" : row.time_ms < 200 ? "time-mid" : "time-slow";
    }
    const tdTime = el("td", timeTxt);
    tdTime.className = timeCls;

    tr.append(tdName, tdIp, tdRes, tdStatus, tdTime);
    tbody.appendChild(tr);
  }
  show($("results"));
}

/* ---------------- auth / admin ---------------- */
const TOKEN_KEY = "dnscheck_token";
const getToken = () => localStorage.getItem(TOKEN_KEY);
const setToken = (t) => localStorage.setItem(TOKEN_KEY, t);
const clearToken = () => localStorage.removeItem(TOKEN_KEY);

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hide($("loginErr"));
  const resp = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: $("username").value, password: $("password").value }),
  });
  if (!resp.ok) {
    const d = await resp.json().catch(() => ({}));
    err($("loginErr"), d.detail || "Ошибка входа");
    return;
  }
  const data = await resp.json();
  setToken(data.token);
  $("username").value = $("password").value = "";
  loadServers();
});

$("btnLogout").addEventListener("click", () => {
  clearToken();
  hide($("adminBox")); show($("loginBox"));
});

async function adminFetch(url, opts = {}) {
  opts.headers = Object.assign({ Authorization: "Bearer " + getToken() }, opts.headers || {});
  const resp = await fetch(url, opts);
  if (resp.status === 401 || resp.status === 403) {
    // fall back to HTTP Basic with stored creds is not available; ask to re-login
    clearToken();
    hide($("adminBox")); show($("loginBox"));
    err($("loginErr"), "Сессия истекла, войдите снова");
    throw new Error("unauthorized");
  }
  return resp;
}

async function loadServers() {
  try {
    hide($("loginBox")); show($("adminBox")); hide($("adminErr"));
    const resp = await adminFetch("/api/servers");
    if (!resp.ok) return;
    const data = await resp.json();
    const tbody = $("srvTable").querySelector("tbody");
    tbody.innerHTML = "";
    for (const s of data.servers) tbody.appendChild(serverRow(s));
  } catch { /* handled inside adminFetch */ }
}

function serverRow(s) {
  const tr = document.createElement("tr");
  tr.appendChild(el("td", s.name));
  tr.appendChild(el("td", s.ip));

  const tdEn = document.createElement("td");
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.checked = !!s.enabled;
  cb.addEventListener("change", async () => {
    await adminFetch(`/api/servers/${s.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: cb.checked }),
    });
  });
  tdEn.appendChild(cb);
  tr.appendChild(tdEn);

  const tdDel = document.createElement("td");
  const btn = el("button", "Удалить");
  btn.className = "danger small";
  btn.addEventListener("click", async () => {
    if (!confirm(`Удалить сервер ${s.name} (${s.ip})?`)) return;
    await adminFetch(`/api/servers/${s.id}`, { method: "DELETE" });
    tr.remove();
  });
  tdDel.appendChild(btn);
  tr.appendChild(tdDel);
  return tr;
}

$("addForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  hide($("adminErr"));
  const resp = await adminFetch("/api/servers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: $("srvName").value, ip: $("srvIp").value }),
  }).catch(() => null);
  if (!resp) return;
  if (!resp.ok) {
    const d = await resp.json().catch(() => ({}));
    err($("adminErr"), d.detail || "Не удалось добавить сервер");
    return;
  }
  $("srvName").value = $("srvIp").value = "";
  loadServers();
});

/* ---------------- helpers ---------------- */
function el(tag, text) { const x = document.createElement(tag); x.textContent = text; return x; }
function show(x) { x.classList.remove("hidden"); }
function hide(x) { x.classList.add("hidden"); }
function err(box, msg) { box.textContent = msg; show(box); }

/* ---------------- boot ---------------- */
initTypes();
if (getToken() && !$("viewAdmin").classList.contains("hidden")) loadServers();
