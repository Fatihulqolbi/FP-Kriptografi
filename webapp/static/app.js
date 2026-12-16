// SecureShare Web: logika antarmuka. Semua kriptografi dikerjakan di server (modul secureshare/).
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (h, n = 18) => (h.length > 2 * n + 3 ? `${h.slice(0, n)}...${h.slice(-8)}` : h);

let USERS = [];
let lastPackage = null;
let lastPackageName = "paket.ss";

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}

async function api(url, opts = {}) {
  const r = await fetch(url, opts);
  let data;
  try { data = await r.json(); } catch { data = { ok: false, error: `HTTP ${r.status}` }; }
  return data;
}

function download(name, blob) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function withBusy(btn, fn) {
  const old = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = "Memproses...";
  try { await fn(); } finally { btn.disabled = false; btn.innerHTML = old; }
}

// tabs
function showTab(name) {
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  $$(".tab").forEach((t) => t.classList.toggle("active", t.id === `tab-${name}`));
  window.scrollTo({ top: 0 });
}
$$("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
// tombol/tautan lain (beranda, footer, CTA) yang berpindah tab
document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-go]");
  if (!el) return;
  e.preventDefault();
  showTab(el.dataset.go);
});

// ilustrasi kurva (beranda)
// Kurva real y^2 = x^3 - x + 1 dengan P(-1,1) + Q(0,1) = R(1,-1): garis y = 1 memotong kurva di (1,1) = -R.
function drawCurveArt() {
  const svg = $("#curve-art");
  if (!svg) return;
  const sx = (x) => 200 + x * 82, sy = (y) => 150 - y * 46;
  const f = (x) => x ** 3 - x + 1;
  const x0 = -1.3247;  // akar real x^3 - x + 1 = 0
  const up = [], lo = [];
  for (let x = x0; x <= 2.05; x += 0.01) {
    const y = Math.sqrt(Math.max(0, f(x)));
    up.push(`${sx(x).toFixed(1)},${sy(y).toFixed(1)}`);
    lo.unshift(`${sx(x).toFixed(1)},${sy(-y).toFixed(1)}`);
  }
  const path = `M${lo.join(" L")} L${up.join(" L")}`;
  const dot = (x, y, c, t, dx = 8, dy = -10) => `
    <circle cx="${sx(x)}" cy="${sy(y)}" r="7" fill="${c}" />
    <circle cx="${sx(x)}" cy="${sy(y)}" r="14" fill="${c}" opacity=".18" />
    <text x="${sx(x) + dx}" y="${sy(y) + dy}" fill="${c}" font-size="14" font-weight="700">${t}</text>`;
  svg.innerHTML = `
    <defs><filter id="cg"><feGaussianBlur stdDeviation="5"/></filter></defs>
    <line x1="0" y1="${sy(0)}" x2="400" y2="${sy(0)}" stroke="rgba(255,255,255,.12)"/>
    <line x1="${sx(0)}" y1="0" x2="${sx(0)}" y2="300" stroke="rgba(255,255,255,.12)"/>
    <path d="${path}" fill="none" stroke="#c4f82a" stroke-width="6" opacity=".45" filter="url(#cg)"/>
    <path d="${path}" fill="none" stroke="#c4f82a" stroke-width="2.5"/>
    <line x1="${sx(-1.6)}" y1="${sy(1)}" x2="${sx(1.8)}" y2="${sy(1)}" stroke="#ffa53d" stroke-width="1.5" stroke-dasharray="6 5"/>
    <line x1="${sx(1)}" y1="${sy(1)}" x2="${sx(1)}" y2="${sy(-1)}" stroke="#3de0d0" stroke-width="1.5" stroke-dasharray="4 4"/>
    ${dot(-1, 1, "#c4f82a", "P", -22)}${dot(0, 1, "#c4f82a", "Q", 6, -12)}
    ${dot(1, 1, "#ffa53d", "−R", 14, -14)}${dot(1, -1, "#3de0d0", "R = P + Q", 18, 24)}
    <text x="14" y="26" fill="#9aa596" font-size="13" font-style="italic">y² = x³ − x + 1</text>`;
}

// kunci
async function loadCurve() {
  const c = await api("/api/curve");
  $("#curve").innerHTML = ["p", "a", "b", "gx", "gy", "n", "h"]
    .map((k) => `<dt>${k === "gx" ? "Gx" : k === "gy" ? "Gy" : k}</dt><dd>${esc(c[k])}</dd>`).join("");
}

async function loadUsers() {
  USERS = await api("/api/users");
  $("#users").innerHTML = USERS.length
    ? USERS.map((u) => `
      <tr>
        <td><b>${esc(u.name)}</b></td>
        <td class="mono">${esc(u.fingerprint)}</td>
        <td class="mono" title="${esc(u.qx)}">${esc(short(u.qx, 14))}</td>
        <td style="white-space:nowrap">
          <a href="/api/users/${encodeURIComponent(u.name)}/pub"><button class="link">Unduh .pub</button></a>
          <button class="link danger" data-del="${esc(u.name)}">Hapus</button>
        </td>
      </tr>`).join("")
    : `<tr><td colspan="4" class="muted">Belum ada pengguna.</td></tr>`;
  $$("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`Hapus pengguna ${b.dataset.del}?`)) return;
    await api(`/api/users/${encodeURIComponent(b.dataset.del)}`, { method: "DELETE" });
    loadUsers();
  }));
  // isi semua dropdown pengguna
  $$(".user-select").forEach((sel) => {
    const prev = sel.value;
    sel.innerHTML = USERS.map((u) => `<option value="${esc(u.name)}">${esc(u.name)}</option>`).join("");
    if (USERS.some((u) => u.name === prev)) sel.value = prev;
    else if (sel.dataset.default && USERS.length > 1) {
      const bob = USERS.find((u) => u.name === "bob");
      sel.value = bob ? bob.name : USERS[1].name;
    } else if (USERS.length) {
      const alice = USERS.find((u) => u.name === "alice");
      sel.value = alice ? alice.name : USERS[0].name;
    }
  });
}

$("#form-user").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("#new-name").value.trim();
  const r = await api("/api/users", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }),
  });
  if (!r.ok) return toast(r.error);
  $("#new-name").value = "";
  $("#new-user-out").innerHTML = `
    <div class="steps" style="margin-top:12px">
      <div class="step"><b>Kunci privat d</b><span class="f">d ∈ [1, n − 1], acak (CSPRNG)</span><pre>${esc(r.d)}</pre></div>
      <div class="step"><b>Kunci publik Q = dG</b><span class="f">dihitung dalam ${r.time_ms} ms</span>
        <pre>Q.x = ${esc(r.qx)}\nQ.y = ${esc(r.qy)}\nSEC1 terkompresi (33 byte): ${esc(r.pub_compressed)}</pre></div>
      <div class="step"><b>Fingerprint</b><pre>${esc(r.fingerprint)}</pre></div>
    </div>
    <div class="secret">Kunci privat hanya ditampilkan di sini untuk keperluan edukasi. Pada sistem nyata, d tidak pernah ditampilkan atau dikirim.</div>`;
  loadUsers();
});

// kirim
$("#form-send").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  if (!$("#send-file").files.length && !fd.get("text").trim()) return toast("Pilih file atau tulis pesan dulu");
  await withBusy(e.submitter || $("#form-send button"), async () => {
    const r = await api("/api/send", { method: "POST", body: fd });
    if (!r.ok) return toast(r.error);
    lastPackage = r.package;
    lastPackageName = r.package_name;
    $("#send-steps").innerHTML = r.steps.map((s) => `
      <div class="step"><b>${esc(s.step)}</b><span class="f">${esc(s.formula)}</span><pre>${esc(s.value)}</pre></div>`).join("")
      + `<p class="muted small">Total waktu: ${r.time_ms} ms (implementasi ECC Python murni)</p>`;
    $("#pkg-json").textContent = JSON.stringify(r.package, null, 2);
    $("#send-result").classList.remove("hidden");
    $("#pkg-text").value = JSON.stringify(r.package, null, 2);
    // atur form terima: penerima = recipient, pengirim = sender
    const recvForm = $("#form-recv");
    recvForm.recipient.value = fd.get("recipient");
    recvForm.sender.value = fd.get("sender");
    toast("Paket berhasil dibuat");
  });
});
$("#btn-dl-pkg").addEventListener("click", () => {
  if (lastPackage) download(lastPackageName, new Blob([JSON.stringify(lastPackage, null, 2)], { type: "application/json" }));
});
$("#btn-to-receive").addEventListener("click", () => showTab("receive"));

// terima
$("#recv-file").addEventListener("change", async (e) => {
  const f = e.target.files[0];
  if (!f) return;
  $("#pkg-text").value = await f.text();
  toast(`Paket ${f.name} dimuat`);
});

$("#form-recv").addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("#pkg-text").value.trim();
  if (!text) return toast("Unggah paket .ss atau kirim file dulu");
  const fd = new FormData();
  fd.set("recipient", e.target.recipient.value);
  fd.set("sender", e.target.sender.value);
  fd.set("package_text", text);
  if ($("#use-maxage").checked) fd.set("max_age", $("#maxage").value);
  await withBusy(e.submitter || $("#form-recv button"), async () => {
    const r = await api("/api/receive", { method: "POST", body: fd });
    const steps = r.steps || [];
    $("#recv-steps").innerHTML = steps.length
      ? steps.map((s) => `<li class="${s.ok ? "ok" : "bad"}"><span class="st">${s.ok ? "Lolos" : "Gagal"}</span>${esc(s.step)}<small>${esc(s.detail)}</small></li>`).join("")
      : `<li class="bad"><span class="st">Gagal</span>${esc(r.error || "Gagal")}</li>`;
    if (!r.ok) {
      $("#recv-result").innerHTML = `<div class="banner bad">Paket ditolak<br><span style="font-weight:400">${esc(r.error)}</span></div>`;
      return;
    }
    $("#recv-result").innerHTML = `
      <div class="banner ok">Paket asli dari pengirim terverifikasi dan file berhasil didekripsi
        <div style="font-weight:400;margin:6px 0">${esc(r.filename)}, ${r.size} byte, dikirim ${esc(r.timestamp)}, diproses dalam ${r.time_ms} ms</div>
        ${r.is_text ? `<pre>${esc(r.preview)}</pre>` : ""}
        <button id="btn-dl-file" class="primary">Unduh ${esc(r.filename)}</button>
      </div>`;
    $("#btn-dl-file").addEventListener("click", () => {
      const bin = Uint8Array.from(atob(r.data_b64), (c) => c.charCodeAt(0));
      download(r.filename, new Blob([bin]));
    });
  });
});

// serangan
$$(".attack").forEach((b) => b.addEventListener("click", () => {
  const title = b.querySelector("b").textContent;  // dibaca sebelum teks tombol berubah
  return withBusy(b, async () => {
  const r = await api(`/api/attack/${b.dataset.attack}`, { method: "POST" });
  if (!r.ok) return toast(r.error);
  const out = $("#attack-out");
  out.classList.remove("hidden");
  out.innerHTML = `
    <div class="row between"><h2>${esc(title)}</h2>
      <span class="banner ${r.defended ? "ok" : "bad"}" style="margin:0;padding:6px 12px">${r.defended ? "Serangan berhasil dicegah" : "Serangan berhasil"}</span></div>
    <ul class="log">${r.log.map((l) => `<li class="${l.kind}">${esc(l.text)}</li>`).join("")}</ul>
    ${r.steps.length ? `<h3 style="font-size:14px;margin:8px 0">Pemeriksaan di sisi Bob</h3>
      <ul class="checklist">${r.steps.map((s) => `<li class="${s.ok ? "ok" : "bad"}"><span class="st">${s.ok ? "Lolos" : "Gagal"}</span>${esc(s.step)}<small>${esc(s.detail)}</small></li>`).join("")}</ul>` : ""}
    <p class="lesson">${esc(r.lesson)}</p>`;
  out.scrollIntoView({ behavior: "smooth", block: "start" });
  });
}));

// kalkulator kurva
const toy = { points: [], P: null, Q: null, R: null, multiples: [] };
const X = (x) => 40 + x * 33;
const Y = (y) => 360 - y * 33;

function drawToy() {
  const svg = $("#toy-svg");
  let s = "";
  for (let i = 0; i <= 10; i++) {
    s += `<line x1="${X(i)}" y1="${Y(0)}" x2="${X(i)}" y2="${Y(10)}" stroke="rgba(255,255,255,0.06)"/>`;
    s += `<line x1="${X(0)}" y1="${Y(i)}" x2="${X(10)}" y2="${Y(i)}" stroke="rgba(255,255,255,0.06)"/>`;
    s += `<text x="${X(i)}" y="${Y(0) + 18}" font-size="11" text-anchor="middle" fill="#6f786d">${i}</text>`;
    s += `<text x="${X(0) - 14}" y="${Y(i) + 4}" font-size="11" text-anchor="middle" fill="#6f786d">${i}</text>`;
  }
  s += `<line x1="${X(0)}" y1="${Y(5.5)}" x2="${X(10)}" y2="${Y(5.5)}" stroke="rgba(255,107,94,0.45)" stroke-dasharray="4 4"/>`;
  // garis kelipatan kP
  if (toy.multiples.length) {
    const ms = toy.multiples.filter(Boolean);
    s += `<polyline points="${ms.map((m) => `${X(m[0])},${Y(m[1])}`).join(" ")}" fill="none" stroke="rgba(196,248,42,0.35)" stroke-width="1.5"/>`;
    toy.multiples.forEach((m, i) => {
      if (m) s += `<text x="${X(m[0]) - 12}" y="${Y(m[1]) + 20}" font-size="10" fill="#c4f82a">${i + 1}P</text>`;
    });
  }
  const eq = (a, b) => a && b && a[0] === b[0] && a[1] === b[1];
  toy.points.forEach((p) => {
    let color = "#4b5548", r = 6, label = "";
    if (eq(p, toy.R)) { color = "var(--R)"; r = 9; label = "R"; }
    if (eq(p, toy.Q)) { color = "var(--Q)"; r = 9; label = "Q"; }
    if (eq(p, toy.P)) { color = "var(--P)"; r = 9; label = eq(p, toy.Q) ? "P=Q" : "P"; }
    s += `<g class="pt" data-x="${p[0]}" data-y="${p[1]}"><circle cx="${X(p[0])}" cy="${Y(p[1])}" r="${r}" fill="${color}"/>
      <text x="${X(p[0]) + 9}" y="${Y(p[1]) - 8}" font-size="10" fill="#9aa596">(${p[0]},${p[1]})</text>
      ${label ? `<text x="${X(p[0]) - 12}" y="${Y(p[1]) - 10}" font-size="12" font-weight="700" fill="${color}">${label}</text>` : ""}</g>`;
  });
  svg.innerHTML = s;
  $$(".pt", svg).forEach((g) => g.addEventListener("click", () => {
    const p = [+g.dataset.x, +g.dataset.y];
    if (!toy.P || (toy.P && toy.Q)) { toy.P = p; toy.Q = null; } else { toy.Q = p; }
    toy.R = null; toy.multiples = [];
    updateToyLabels(); drawToy();
  }));
}
function fmt(p) { return p ? `(${p[0]}, ${p[1]})` : "O"; }
function updateToyLabels() {
  $("#toy-P").textContent = toy.P ? fmt(toy.P) : "–";
  $("#toy-Q").textContent = toy.Q ? fmt(toy.Q) : "–";
}
async function toyOp(op) {
  if (!toy.P) return toast("Klik sebuah titik untuk memilih P");
  if (op === "add" && !toy.Q) return toast("Klik titik kedua untuk memilih Q");
  const r = await api("/api/toy", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ op, P: toy.P, Q: toy.Q, k: +$("#toy-k").value }),
  });
  if (!r.ok) return toast(r.error);
  toy.R = r.result;
  toy.multiples = r.multiples || [];
  const title = op === "add" ? `P + Q = ${fmt(toy.P)} + ${fmt(toy.Q)}` : op === "double" ? `2P = 2 × ${fmt(toy.P)}` : `${$("#toy-k").value}P`;
  $("#toy-out").innerHTML = `
    <div class="step"><b>${esc(title)}</b><pre>${r.lines.map(esc).join("\n")}</pre></div>
    <div class="banner ok" style="margin-top:0">Hasil R = ${fmt(r.result)}</div>
    ${toy.multiples.length ? `<div class="step"><b>Kelipatan P (siklus grup, orde ${toy.multiples.findIndex((m) => !m) + 1})</b><pre>${toy.multiples.map((m, i) => `${i + 1}P = ${fmt(m)}`).join("\n")}</pre></div>` : ""}`;
  drawToy();
}
$("#toy-add").addEventListener("click", () => toyOp("add"));
$("#toy-dbl").addEventListener("click", () => toyOp("double"));
$("#toy-mul").addEventListener("click", () => toyOp("mul"));
$("#toy-reset").addEventListener("click", () => {
  Object.assign(toy, { P: null, Q: null, R: null, multiples: [] });
  $("#toy-out").innerHTML = ""; updateToyLabels(); drawToy();
});

async function loadToy() {
  const r = await api("/api/toy/points");
  toy.points = r.points;
  $("#toy-info").textContent = `${r.points.length} titik + O = ${r.order} elemen. Grup berorde prima, sehingga setiap titik ≠ O adalah generator. Garis putus-putus y = 5,5 menunjukkan simetri P dan −P.`;
  drawToy();
}

loadCurve();
loadUsers();
loadToy();
drawCurveArt();
if (location.hash && $(`#tab-${location.hash.slice(1)}`)) showTab(location.hash.slice(1));
