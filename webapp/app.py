"""
SecureShare Web: antarmuka website untuk SecureShare.

Website ini hanya lapisan tampilan. Seluruh operasi kriptografi (ECC, ECDH,
ECDSA, HKDF) tetap memanggil modul `secureshare/` yang sama dengan versi CLI.

Jalankan dari folder SecureShare:
    python webapp/app.py
lalu buka http://127.0.0.1:5000

Catatan desain: untuk keperluan demo, satu server lokal menyimulasikan
beberapa pengguna (Alice, Bob, Mallory, ...) sehingga kunci privat mereka
disimpan di folder webapp/data/. Pada penerapan nyata, kunci privat hanya
disimpan di perangkat masing-masing pengguna.
"""

from __future__ import annotations

import base64
import copy
import os
import json
import re
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from flask import Flask, jsonify, render_template, request, send_file  # noqa: E402

from attacks.nonce_reuse import recover_private_key  # noqa: E402
from secureshare import ecdsa  # noqa: E402
from secureshare.ecc import P256, TOY_E11, Point, scalar_mult_double_and_add  # noqa: E402
from secureshare.ecdh import ecdh_shared_secret, hkdf_sha256  # noqa: E402
from secureshare.keys import (  # noqa: E402
    PrivateKey,
    generate_private_key,
    load_private_key,
    load_public_key,
    save_private_key,
    save_public_key,
)
from secureshare.protocol import (  # noqa: E402
    SecureShareError,
    _derive_key,
    _header_bytes,
    decrypt_file,
    encrypt_file,
)

DATA = Path(os.environ.get("SECURESHARE_WEB_DATA", Path(__file__).resolve().parent / "data" / "users"))
DATA.mkdir(parents=True, exist_ok=True)
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB


def short(h: str, n: int = 20) -> str:
    h = str(h)
    return h if len(h) <= 2 * n + 3 else f"{h[:n]}...{h[-8:]}"


def err(msg: str, code: int = 400):
    return jsonify({"ok": False, "error": msg}), code


# ---------------------------------------------------------------------------
# Manajemen pengguna / kunci
# ---------------------------------------------------------------------------
def user_names() -> list[str]:
    return sorted(p.stem for p in DATA.glob("*.pub"))


def get_priv(name: str) -> PrivateKey:
    if not NAME_RE.match(name or "") or not (DATA / f"{name}.key").exists():
        raise ValueError(f"Pengguna '{name}' tidak ditemukan")
    return load_private_key(DATA / f"{name}.key")[0]


def get_pub(name: str):
    if not NAME_RE.match(name or "") or not (DATA / f"{name}.pub").exists():
        raise ValueError(f"Pengguna '{name}' tidak ditemukan")
    return load_public_key(DATA / f"{name}.pub")[0]


def user_info(name: str) -> dict:
    pub = get_pub(name)
    return {
        "name": name,
        "fingerprint": pub.fingerprint(),
        "qx": hex(pub.Q.x),
        "qy": hex(pub.Q.y),
        "pub_hex": pub.to_bytes().hex(),
        "pub_compressed": pub.to_bytes(compressed=True).hex(),
    }


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/curve")
def api_curve():
    c = P256
    return jsonify({"name": c.name, "p": hex(c.p), "a": "p - 3", "b": hex(c.b),
                    "gx": hex(c.gx), "gy": hex(c.gy), "n": hex(c.n), "h": c.h})


@app.get("/api/users")
def api_users():
    return jsonify([user_info(n) for n in user_names()])


@app.post("/api/users")
def api_create_user():
    name = (request.get_json(silent=True) or {}).get("name", "").strip()
    if not NAME_RE.match(name):
        return err("Nama hanya boleh huruf, angka, _ atau - (maks. 32 karakter)")
    if (DATA / f"{name}.pub").exists():
        return err(f"Pengguna '{name}' sudah ada")
    t0 = time.perf_counter()
    priv = generate_private_key(P256)
    pub = priv.public_key
    dt = (time.perf_counter() - t0) * 1000
    save_private_key(priv, DATA / f"{name}.key", name)
    save_public_key(pub, DATA / f"{name}.pub", name)
    info = user_info(name)
    info.update({"ok": True, "d": hex(priv.d), "time_ms": round(dt, 2)})
    return jsonify(info)


@app.delete("/api/users/<name>")
def api_delete_user(name):
    if not NAME_RE.match(name):
        return err("Nama tidak valid")
    for ext in ("key", "pub"):
        (DATA / f"{name}.{ext}").unlink(missing_ok=True)
    return jsonify({"ok": True})


@app.get("/api/users/<name>/pub")
def api_download_pub(name):
    if not NAME_RE.match(name) or not (DATA / f"{name}.pub").exists():
        return err("Tidak ditemukan", 404)
    return send_file(DATA / f"{name}.pub", as_attachment=True, download_name=f"{name}.pub")


# ---------------------------------------------------------------------------
# Kirim & terima
# ---------------------------------------------------------------------------
@app.post("/api/send")
def api_send():
    try:
        sender_name = request.form["sender"]
        rcpt_name = request.form["recipient"]
        f = request.files.get("file")
        text = request.form.get("text", "")
        if f and f.filename:
            data, filename = f.read(), f.filename
        elif text:
            data, filename = text.encode(), request.form.get("filename") or "pesan.txt"
        else:
            return err("Pilih file atau tulis pesan terlebih dahulu")
        if sender_name == rcpt_name:
            return err("Pengirim dan penerima harus berbeda")
        sender = get_priv(sender_name)
        rcpt = get_pub(rcpt_name)
    except (KeyError, ValueError) as exc:
        return err(str(exc))

    trace: dict = {}
    t0 = time.perf_counter()
    pkg = encrypt_file(sender, rcpt, data, filename, trace=trace)
    dt = (time.perf_counter() - t0) * 1000
    eph_hex = trace["ephemeral_pub"]
    steps = [
        {"step": "1. Kunci efemeral", "formula": "e acak dalam [1, n−1], E = eG",
         "value": f"e = {short(trace['ephemeral_priv'])}\nE = {short(eph_hex)}"},
        {"step": "2. ECDH", "formula": "Z = e × Q_B (Bob nanti menghitung Z = d_B × E)",
         "value": f"x(Z) = {short(trace['shared_secret_x'])}"},
        {"step": "3. HKDF-SHA256", "formula": "K = HKDF(x(Z), salt, \"SecureShare-v1\" ‖ E ‖ Q_B)",
         "value": f"salt = {trace['salt']}\nK = {short(trace['aes_key'])}"},
        {"step": "4. AES-256-GCM", "formula": "C = AES-GCM(K, nonce, file, AAD = header)",
         "value": f"nonce = {trace['nonce']}\n{trace['plaintext_bytes']} byte plaintext menjadi {trace['ciphertext_bytes']} byte ciphertext (termasuk tag 16 byte)"},
        {"step": "5. ECDSA", "formula": "(r, s) = Sign(d_A, header ‖ C), k = RFC 6979",
         "value": f"r = {short(trace['signature_r'])}\ns = {short(trace['signature_s'])}"},
    ]
    return jsonify({
        "ok": True,
        "package": pkg,
        "package_name": Path(filename).stem + ".ss",
        "steps": steps,
        "time_ms": round(dt, 1),
        "preview": pkg["ciphertext"][:160],
    })


@app.post("/api/receive")
def api_receive():
    try:
        rcpt_name = request.form["recipient"]
        sender_name = request.form["sender"]
        f = request.files.get("package")
        raw = f.read().decode("utf-8") if f and f.filename else request.form.get("package_text", "")
        if not raw.strip():
            return err("Unggah file paket .ss terlebih dahulu")
        rcpt = get_priv(rcpt_name)
        sender = get_pub(sender_name)
        max_age = request.form.get("max_age")
        max_age = int(max_age) if max_age else None
    except (KeyError, ValueError, UnicodeDecodeError) as exc:
        return err(str(exc))
    trace: dict = {}
    try:
        pkg = json.loads(raw)
        t0 = time.perf_counter()
        res = decrypt_file(rcpt, sender, pkg, max_age_seconds=max_age, trace=trace)
        dt = (time.perf_counter() - t0) * 1000
    except json.JSONDecodeError:
        return jsonify({"ok": False, "error": "Paket bukan JSON yang valid", "steps": []})
    except SecureShareError as exc:
        return jsonify({"ok": False, "error": str(exc), "steps": trace.get("steps", [])})
    is_text = True
    try:
        preview = res.data.decode("utf-8")[:2000]
    except UnicodeDecodeError:
        is_text, preview = False, ""
    return jsonify({
        "ok": True,
        "filename": res.filename,
        "data_b64": base64.b64encode(res.data).decode(),
        "size": len(res.data),
        "is_text": is_text,
        "preview": preview,
        "sender_fingerprint": res.sender_fingerprint,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(res.timestamp)),
        "steps": trace.get("steps", []),
        "time_ms": round(dt, 1),
    })


# ---------------------------------------------------------------------------
# Simulasi serangan
# ---------------------------------------------------------------------------
def _try_receive(rcpt, sender_pub, pkg, **kw):
    trace: dict = {}
    try:
        decrypt_file(rcpt, sender_pub, pkg, trace=trace, **kw)
        return False, "DITERIMA (serangan berhasil!)", trace["steps"]
    except SecureShareError as exc:
        return True, str(exc), trace.get("steps", [])


def attack_tamper():
    alice, bob = generate_private_key(), generate_private_key()
    pkg = encrypt_file(alice, bob.public_key, b"Transfer Rp 100.000 ke rekening 123", "perintah.txt")
    bad = copy.deepcopy(pkg)
    ct = bytearray(base64.b64decode(bad["ciphertext"]))
    ct[5] ^= 0x01
    bad["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    rejected, msg, steps = _try_receive(bob, alice.public_key, bad)
    return {
        "log": [
            ("info", "Alice mengirim paket berisi 'Transfer Rp 100.000 ke rekening 123' ke Bob."),
            ("info", "Mallory mencegat paket dan membalik 1 bit pada byte ke-6 ciphertext."),
            ("ok" if rejected else "bad", f"Bob: {msg}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "Tanda tangan ECDSA mencakup header ‖ ciphertext, jadi perubahan 1 bit pun terdeteksi. Tag AES-GCM menjadi lapisan kedua.",
    }


def attack_header():
    alice, bob = generate_private_key(), generate_private_key()
    pkg = encrypt_file(alice, bob.public_key, b"isi dokumen", "laporan.pdf")
    bad = copy.deepcopy(pkg)
    bad["header"]["filename"] = "laporan.pdf.exe"
    rejected, msg, steps = _try_receive(bob, alice.public_key, bad)
    return {
        "log": [
            ("info", "Mallory mengganti nama file pada header dari 'laporan.pdf' menjadi 'laporan.pdf.exe'."),
            ("ok" if rejected else "bad", f"Bob: {msg}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "Header tidak dienkripsi tetapi tetap dilindungi: ikut ditandatangani ECDSA dan menjadi AAD pada AES-GCM.",
    }


def attack_impersonate():
    alice, bob, mallory = generate_private_key(), generate_private_key(), generate_private_key()
    forged = encrypt_file(mallory, bob.public_key, b"Halo Bob, ini Alice. Kirim password-mu ya.", "pesan.txt")
    forged["header"]["sender_pub"] = alice.public_key.to_bytes().hex()
    rejected, msg, steps = _try_receive(bob, alice.public_key, forged)
    return {
        "log": [
            ("info", "Mallory membuat paket untuk Bob dan menulis kunci publik ALICE di kolom sender_pub."),
            ("info", "Mallory menandatangani dengan kunci privatnya sendiri karena tidak memiliki d_A."),
            ("ok" if rejected else "bad", f"Bob: {msg}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "Tanpa d_A, tidak ada yang bisa membuat (r, s) yang lolos verifikasi dengan Q_A. Untuk itu ECDLP harus dipecahkan.",
    }


def attack_eavesdrop():
    alice, bob, eve = generate_private_key(), generate_private_key(), generate_private_key()
    pkg = encrypt_file(alice, bob.public_key, b"PIN brankas: 482913", "pin.txt")
    h = pkg["header"]
    eph = bytes.fromhex(h["ephemeral_pub"])
    from secureshare.keys import PublicKey

    z_eve = ecdh_shared_secret(eve, PublicKey.from_bytes(P256, eph))
    k_eve = _derive_key(z_eve, bytes.fromhex(h["salt"]), eph, bytes.fromhex(h["recipient_pub"]))
    try:
        AESGCM(k_eve).decrypt(bytes.fromhex(h["nonce"]), base64.b64decode(pkg["ciphertext"]), _header_bytes(h))
        ok = False
    except InvalidTag:
        ok = True
    return {
        "log": [
            ("info", f"Eve menyadap paket. Yang terlihat: E = {short(h['ephemeral_pub'])}, ciphertext, dan tanda tangan."),
            ("info", f"Eve mencoba ECDH dengan kuncinya sendiri: x(d_Eve × E) = {short(z_eve.hex())}"),
            ("ok" if ok else "bad", "Dekripsi AES-GCM GAGAL, karena kunci Eve ≠ kunci Bob." if ok else "Eve berhasil membaca!"),
            ("info", "Satu-satunya cara lain adalah mencari e dari E = eG, yaitu memecahkan ECDLP (≈ 2^128 operasi)."),
        ],
        "steps": [], "defended": ok,
        "lesson": "Kerahasiaan bergantung pada ECDH: hanya pemilik d_B yang dapat menghitung Z = d_B × E = e × Q_B.",
    }


def attack_invalid_point():
    alice, bob = generate_private_key(), generate_private_key()
    pkg = encrypt_file(alice, bob.public_key, b"data", "x.txt")
    bad = copy.deepcopy(pkg)
    bad["header"]["ephemeral_pub"] = "04" + "00" * 63 + "01"   # (0, 1) tidak ada di P-256
    rejected, msg, steps = _try_receive(bob, alice.public_key, bad)
    return {
        "log": [
            ("info", "Mallory mengganti kunci efemeral E dengan titik (0, 1), yang tidak berada di kurva P-256."),
            ("info", "Tujuannya invalid-curve attack: membocorkan d_B mod bilangan kecil sedikit demi sedikit."),
            ("ok" if rejected else "bad", f"Bob: {msg}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "Setiap kunci publik divalidasi (format, rentang 0 ≤ x, y < p, persamaan kurva, bukan O) sebelum dipakai di ECDH.",
    }


def attack_replay():
    alice, bob = generate_private_key(), generate_private_key()
    old = encrypt_file(alice, bob.public_key, b"Setujui pembayaran", "acc.txt", timestamp=int(time.time()) - 86400 * 3)
    rejected, msg, steps = _try_receive(bob, alice.public_key, old, max_age_seconds=3600)
    return {
        "log": [
            ("info", "Mallory menyimpan paket asli Alice dari 3 hari lalu, lalu mengirimkannya ulang ke Bob."),
            ("info", "Tanda tangannya asli dan valid, tetapi timestamp ikut ditandatangani sehingga tidak dapat diubah."),
            ("ok" if rejected else "bad", f"Bob (max-age 1 jam): {msg}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "Timestamp yang ditandatangani + batas umur paket memitigasi replay attack.",
    }


def attack_nonce_reuse():
    n = P256.n
    victim = generate_private_key()
    m1 = b"Saya menyetujui transfer Rp 100.000 ke Bob"
    m2 = b"Laporan mingguan tim keamanan"
    k = secrets.randbelow(n - 1) + 1
    s1 = ecdsa.sign_with_nonce(victim, m1, k)
    s2 = ecdsa.sign_with_nonce(victim, m2, k)
    k_rec, d_rec = recover_private_key(m1, s1, m2, s2, n)
    forged_msg = b"Saya menyetujui transfer Rp 1.000.000.000 ke Mallory"
    forged = ecdsa.sign(PrivateKey(P256, d_rec), forged_msg)
    valid = ecdsa.verify(victim.public_key, forged_msg, forged)
    g1, g2 = ecdsa.sign(victim, m1), ecdsa.sign(victim, m2)
    return {
        "log": [
            ("info", f"Kunci privat korban (rahasia): d = {short(hex(victim.d))}"),
            ("info", "Implementasi buruk: dua pesan ditandatangani dengan nonce k yang SAMA."),
            ("info", f"Sig 1: r = {short(hex(s1[0]))}"),
            ("info", f"Sig 2: r = {short(hex(s2[0]))}. Nilai r sama, berarti nonce dipakai ulang."),
            ("bad", f"k = (e1 − e2)/(s1 − s2) mod n = {short(hex(k_rec))}"),
            ("bad", f"d = (s1 × k − e1)/r mod n = {short(hex(d_rec))}, {'sama persis dengan kunci korban' if d_rec == victim.d else 'berbeda dari kunci korban'}"),
            ("bad", f"Penyerang memalsukan tanda tangan untuk '{forged_msg.decode()}', hasil verifikasinya {'VALID' if valid else 'tidak valid'}"),
            ("ok", f"SecureShare memakai RFC 6979: r(m1) = {short(hex(g1[0]), 12)}, r(m2) = {short(hex(g2[0]), 12)}. Nilai r selalu berbeda sehingga serangan tidak bisa diterapkan."),
        ],
        "steps": [], "defended": g1[0] != g2[0],
        "lesson": "Nonce ECDSA wajib unik dan rahasia. Kasus nyata: Sony PS3 (2010). Mitigasinya: nonce deterministik RFC 6979.",
    }


def attack_mitm():
    alice, bob, mallory = generate_private_key(), generate_private_key(), generate_private_key()
    kdf = lambda z: hkdf_sha256(z, b"", b"plain-ecdh", 32)  # noqa: E731
    ka = kdf(ecdh_shared_secret(alice, mallory.public_key))
    km1 = kdf(ecdh_shared_secret(mallory, alice.public_key))
    kb = kdf(ecdh_shared_secret(bob, mallory.public_key))
    km2 = kdf(ecdh_shared_secret(mallory, bob.public_key))
    forged = encrypt_file(mallory, bob.public_key, b"PIN brankas: 000000", "pin.txt")
    forged["header"]["sender_pub"] = alice.public_key.to_bytes().hex()
    rejected, msg, steps = _try_receive(bob, alice.public_key, forged)
    return {
        "log": [
            ("info", "Skenario A, ECDH TANPA tanda tangan: Mallory mengganti A = aG dan B = bG dengan M = mG."),
            ("bad", f"Kunci Alice {short(ka.hex(), 10)} sama dengan kunci Mallory-1 {short(km1.hex(), 10)}: {'ya' if ka == km1 else 'tidak'}"),
            ("bad", f"Kunci Bob   {short(kb.hex(), 10)} sama dengan kunci Mallory-2 {short(km2.hex(), 10)}: {'ya' if kb == km2 else 'tidak'}"),
            ("bad", "Mallory dapat membaca dan mengubah semua file tanpa ketahuan."),
            ("info", "Skenario B, SecureShare: Mallory mengganti E dan isi file, lalu mengaku sebagai Alice."),
            ("ok" if rejected else "bad", f"Bob: {msg}"),
            ("info", f"Fingerprint Alice asli {alice.public_key.fingerprint()} ≠ palsu {mallory.public_key.fingerprint()}"),
        ],
        "steps": steps, "defended": rejected,
        "lesson": "ECDH murni tidak mengautentikasi lawan bicara. ECDSA + kunci publik yang diverifikasi via fingerprint menutup celah MITM.",
    }


ATTACKS = {
    "tamper": attack_tamper, "header": attack_header, "impersonate": attack_impersonate,
    "eavesdrop": attack_eavesdrop, "invalid_point": attack_invalid_point, "replay": attack_replay,
    "nonce_reuse": attack_nonce_reuse, "mitm": attack_mitm,
}


@app.post("/api/attack/<name>")
def api_attack(name):
    fn = ATTACKS.get(name)
    if not fn:
        return err("Serangan tidak dikenal", 404)
    res = fn()
    res["log"] = [{"kind": k, "text": t} for k, t in res["log"]]
    return jsonify({"ok": True, **res})


# ---------------------------------------------------------------------------
# Kalkulator kurva kecil (contoh slide: y^2 = x^3 + x + 6 mod 11)
# ---------------------------------------------------------------------------
def _pt(v) -> Point:
    if v is None or v == "O":
        return TOY_E11.infinity
    return Point(TOY_E11, int(v[0]), int(v[1]))


def _ser(P: Point):
    return None if P.is_infinity else [P.x, P.y]


@app.get("/api/toy/points")
def api_toy_points():
    c = TOY_E11
    pts = [[x, y] for x in range(c.p) for y in range(c.p) if c.is_on_curve(x, y)]
    return jsonify({"p": c.p, "a": c.a, "b": c.b, "points": pts, "order": len(pts) + 1})


@app.post("/api/toy")
def api_toy():
    body = request.get_json(silent=True) or {}
    p, a = TOY_E11.p, TOY_E11.a
    try:
        op = body.get("op")
        P = _pt(body.get("P"))
        lines = []
        if op == "add":
            Q = _pt(body.get("Q"))
            R = P + Q
            if not P.is_infinity and not Q.is_infinity and P.x != Q.x:
                num, den = (Q.y - P.y) % p, (Q.x - P.x) % p
                inv = pow(den, -1, p)
                m = num * inv % p
                lines = [
                    f"m = (yq − yp)/(xq − xp) = ({Q.y} − {P.y})/({Q.x} − {P.x}) = {num} × {den}⁻¹ mod {p} = {num} × {inv} mod {p} = {m}",
                    f"xr = m² − xp − xq = {m}² − {P.x} − {Q.x} mod {p} = {R.x}",
                    f"yr = m(xp − xr) − yp = {m}({P.x} − {R.x}) − {P.y} mod {p} = {R.y}",
                ]
            elif not P.is_infinity and not Q.is_infinity and (P.y + Q.y) % p == 0:
                lines = ["Q = −P (x sama, y berlawanan), garisnya vertikal sehingga P + Q = O"]
            elif P == Q:
                lines = ["P = Q, sehingga dipakai rumus penggandaan titik (2P)"]
            return jsonify({"ok": True, "result": _ser(R), "lines": lines, "highlight": [_ser(P), _ser(Q)]})
        if op == "double":
            R = P.double()
            if not P.is_infinity and P.y != 0:
                num, den = (3 * P.x * P.x + a) % p, (2 * P.y) % p
                inv = pow(den, -1, p)
                m = num * inv % p
                lines = [
                    f"m = (3xp² + a)/(2yp) = (3 × {P.x}² + {a})/(2 × {P.y}) = {num} × {den}⁻¹ mod {p} = {num} × {inv} mod {p} = {m}",
                    f"xr = m² − 2xp = {m}² − 2 × {P.x} mod {p} = {R.x}",
                    f"yr = m(xp − xr) − yp = {m}({P.x} − {R.x}) − {P.y} mod {p} = {R.y}",
                ]
            return jsonify({"ok": True, "result": _ser(R), "lines": lines, "highlight": [_ser(P)]})
        if op == "mul":
            k = int(body.get("k", 1))
            if not 1 <= k <= 1000:
                return err("k harus antara 1 dan 1000")
            R = scalar_mult_double_and_add(k, P)
            bits = bin(k)[2:]
            lines = [f"k = {k} = {bits} (biner), dihitung dengan double-and-add dari kiri ke kanan:"]
            acc = TOY_E11.infinity
            for i, b in enumerate(bits):
                acc = acc.double()
                step = "double"
                if b == "1":
                    acc = acc + P
                    step = "double, lalu + P"
                lines.append(f"bit {i + 1} = {b}: {step}, hasil {'O' if acc.is_infinity else (acc.x, acc.y)}")
            multiples = []
            X = TOY_E11.infinity
            for i in range(1, 14):
                X = X + P
                multiples.append(_ser(X))
            return jsonify({"ok": True, "result": _ser(R), "lines": lines, "highlight": [_ser(P)], "multiples": multiples})
        return err("Operasi tidak dikenal")
    except (ValueError, TypeError) as exc:
        return err(str(exc))


@app.errorhandler(413)
def too_large(_):
    return err("File terlalu besar (maksimal 25 MB)", 413)


if __name__ == "__main__":
    # Siapkan pengguna contoh agar demo bisa langsung dimulai
    if not user_names():
        for nm in ("alice", "bob", "mallory"):
            pk = generate_private_key()
            save_private_key(pk, DATA / f"{nm}.key", nm)
            save_public_key(pk.public_key, DATA / f"{nm}.pub", nm)
    print("SecureShare Web berjalan di  http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
