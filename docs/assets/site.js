// Halaman proyek SecureShare (GitHub Pages). Semua perhitungan berjalan di browser.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}

// Ilustrasi kurva real y^2 = x^3 - x + 1 dengan P(-1,1) + Q(0,1) = R(1,-1).
function drawCurveArt() {
  const svg = $("#curve-art");
  if (!svg) return;
  const sx = (x) => 200 + x * 82, sy = (y) => 150 - y * 46;
  const f = (x) => x ** 3 - x + 1;
  const x0 = -1.3247;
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

// ---------------------------------------------------------------------------
// Kurva contoh dari slide: y^2 = x^3 + x + 6 (mod 11). Rumus sama dengan ecc.py.
// Titik O (titik di tak hingga) direpresentasikan null.
// ---------------------------------------------------------------------------
const E = { p: 11, a: 1, b: 6 };
const mod = (x) => ((x % E.p) + E.p) % E.p;
const inv = (a) => {
  a = mod(a);
  for (let i = 1; i < E.p; i++) if ((a * i) % E.p === 1) return i;
  throw new Error("tidak ada invers");
};
function ptAdd(P, Q) {
  if (!P) return Q;
  if (!Q) return P;
  if (P[0] === Q[0]) return mod(P[1] + Q[1]) === 0 ? null : ptDouble(P);
  const m = mod((Q[1] - P[1]) * inv(Q[0] - P[0]));
  const xr = mod(m * m - P[0] - Q[0]);
  return [xr, mod(m * (P[0] - xr) - P[1])];
}
function ptDouble(P) {
  if (!P || P[1] === 0) return null;
  const m = mod((3 * P[0] * P[0] + E.a) * inv(2 * P[1]));
  const xr = mod(m * m - 2 * P[0]);
  return [xr, mod(m * (P[0] - xr) - P[1])];
}
const fmt = (p) => (p ? `(${p[0]}, ${p[1]})` : "O");
const same = (a, b) => a && b && a[0] === b[0] && a[1] === b[1];

function toyCompute(op, P, Q, k) {
  const p = E.p;
  if (op === "add") {
    const R = ptAdd(P, Q);
    let lines = [];
    if (P[0] !== Q[0]) {
      const num = mod(Q[1] - P[1]), den = mod(Q[0] - P[0]), iv = inv(den), m = (num * iv) % p;
      lines = [
        `m = (yq − yp)/(xq − xp) = (${Q[1]} − ${P[1]})/(${Q[0]} − ${P[0]}) = ${num} × ${den}⁻¹ mod ${p} = ${num} × ${iv} mod ${p} = ${m}`,
        `xr = m² − xp − xq = ${m}² − ${P[0]} − ${Q[0]} mod ${p} = ${R[0]}`,
        `yr = m(xp − xr) − yp = ${m}(${P[0]} − ${R[0]}) − ${P[1]} mod ${p} = ${R[1]}`,
      ];
    } else if (mod(P[1] + Q[1]) === 0) {
      lines = ["Q = −P (x sama, y berlawanan), garisnya vertikal sehingga P + Q = O"];
    } else {
      lines = ["P = Q, sehingga dipakai rumus penggandaan titik (2P)"];
    }
    return { result: R, lines };
  }
  if (op === "double") {
    const R = ptDouble(P);
    let lines = ["yp = 0, garis singgung vertikal sehingga 2P = O"];
    if (P[1] !== 0) {
      const num = mod(3 * P[0] * P[0] + E.a), den = mod(2 * P[1]), iv = inv(den), m = (num * iv) % p;
      lines = [
        `m = (3xp² + a)/(2yp) = (3 × ${P[0]}² + ${E.a})/(2 × ${P[1]}) = ${num} × ${den}⁻¹ mod ${p} = ${num} × ${iv} mod ${p} = ${m}`,
        `xr = m² − 2xp = ${m}² − 2 × ${P[0]} mod ${p} = ${R[0]}`,
        `yr = m(xp − xr) − yp = ${m}(${P[0]} − ${R[0]}) − ${P[1]} mod ${p} = ${R[1]}`,
      ];
    }
    return { result: R, lines };
  }
  // kP dengan double-and-add dari kiri ke kanan
  const bits = k.toString(2);
  const lines = [`k = ${k} = ${bits} (biner), dihitung dengan double-and-add dari kiri ke kanan:`];
  let acc = null;
  [...bits].forEach((b, i) => {
    acc = ptDouble(acc);
    let step = "double";
    if (b === "1") { acc = ptAdd(acc, P); step = "double, lalu + P"; }
    lines.push(`bit ${i + 1} = ${b}: ${step}, hasil ${acc ? `(${acc[0]}, ${acc[1]})` : "O"}`);
  });
  const multiples = [];
  let X = null;
  for (let i = 1; i <= 13; i++) { X = ptAdd(X, P); multiples.push(X); }
  return { result: acc, lines, multiples };
}

// ---------------------------------------------------------------------------
// Tampilan kalkulator (sama dengan tab Kurva di aplikasi)
// ---------------------------------------------------------------------------
const toy = { points: [], P: null, Q: null, R: null, multiples: [] };
const SX = (x) => 40 + x * 33;
const SY = (y) => 360 - y * 33;

function drawToy() {
  const svg = $("#toy-svg");
  let s = "";
  for (let i = 0; i <= 10; i++) {
    s += `<line x1="${SX(i)}" y1="${SY(0)}" x2="${SX(i)}" y2="${SY(10)}" stroke="rgba(255,255,255,0.06)"/>`;
    s += `<line x1="${SX(0)}" y1="${SY(i)}" x2="${SX(10)}" y2="${SY(i)}" stroke="rgba(255,255,255,0.06)"/>`;
    s += `<text x="${SX(i)}" y="${SY(0) + 18}" font-size="11" text-anchor="middle" fill="#6f786d">${i}</text>`;
    s += `<text x="${SX(0) - 14}" y="${SY(i) + 4}" font-size="11" text-anchor="middle" fill="#6f786d">${i}</text>`;
  }
  s += `<line x1="${SX(0)}" y1="${SY(5.5)}" x2="${SX(10)}" y2="${SY(5.5)}" stroke="rgba(255,107,94,0.45)" stroke-dasharray="4 4"/>`;
  if (toy.multiples.length) {
    const ms = toy.multiples.filter(Boolean);
    s += `<polyline points="${ms.map((m) => `${SX(m[0])},${SY(m[1])}`).join(" ")}" fill="none" stroke="rgba(196,248,42,0.35)" stroke-width="1.5"/>`;
    toy.multiples.forEach((m, i) => {
      if (m) s += `<text x="${SX(m[0]) - 12}" y="${SY(m[1]) + 20}" font-size="10" fill="#c4f82a">${i + 1}P</text>`;
    });
  }
  toy.points.forEach((p) => {
    let color = "#4b5548", r = 6, label = "";
    if (same(p, toy.R)) { color = "var(--R)"; r = 9; label = "R"; }
    if (same(p, toy.Q)) { color = "var(--Q)"; r = 9; label = "Q"; }
    if (same(p, toy.P)) { color = "var(--P)"; r = 9; label = same(p, toy.Q) ? "P=Q" : "P"; }
    s += `<g class="pt" data-x="${p[0]}" data-y="${p[1]}"><circle cx="${SX(p[0])}" cy="${SY(p[1])}" r="${r}" fill="${color}"/>
      <text x="${SX(p[0]) + 9}" y="${SY(p[1]) - 8}" font-size="10" fill="#9aa596">(${p[0]},${p[1]})</text>
      ${label ? `<text x="${SX(p[0]) - 12}" y="${SY(p[1]) - 10}" font-size="12" font-weight="700" fill="${color}">${label}</text>` : ""}</g>`;
  });
  svg.innerHTML = s;
  $$(".pt", svg).forEach((g) => g.addEventListener("click", () => {
    const p = [+g.dataset.x, +g.dataset.y];
    if (!toy.P || (toy.P && toy.Q)) { toy.P = p; toy.Q = null; } else { toy.Q = p; }
    toy.R = null; toy.multiples = [];
    updateToyLabels(); drawToy();
  }));
}
function updateToyLabels() {
  $("#toy-P").textContent = toy.P ? fmt(toy.P) : "-";
  $("#toy-Q").textContent = toy.Q ? fmt(toy.Q) : "-";
}
function toyOp(op) {
  if (!toy.P) return toast("Klik sebuah titik untuk memilih P");
  if (op === "add" && !toy.Q) return toast("Klik titik kedua untuk memilih Q");
  const k = Math.trunc(+$("#toy-k").value);
  if (op === "mul" && !(k >= 1 && k <= 1000)) return toast("k harus antara 1 dan 1000");
  const r = toyCompute(op, toy.P, toy.Q, k);
  toy.R = r.result;
  toy.multiples = r.multiples || [];
  const title = op === "add" ? `P + Q = ${fmt(toy.P)} + ${fmt(toy.Q)}` : op === "double" ? `2P = 2 × ${fmt(toy.P)}` : `${k}P`;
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

for (let x = 0; x < E.p; x++)
  for (let y = 0; y < E.p; y++)
    if (mod(y * y - (x * x * x + E.a * x + E.b)) === 0) toy.points.push([x, y]);
$("#toy-info").textContent = `${toy.points.length} titik + O = ${toy.points.length + 1} elemen. Grup berorde prima, sehingga setiap titik selain O adalah generator. Garis putus-putus y = 5,5 menunjukkan simetri P dan −P.`;

drawCurveArt();
drawToy();
