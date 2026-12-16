"""
Antarmuka baris perintah SecureShare.

  python -m secureshare keygen  --name alice --out keys/
  python -m secureshare send    --key keys/alice.key --to keys/bob.pub --in file.pdf --out file.ss
  python -m secureshare receive --key keys/bob.key --from keys/alice.pub --in file.ss --out-dir inbox/
  python -m secureshare inspect --in file.ss
  python -m secureshare fingerprint --pub keys/bob.pub
  python -m secureshare demo        (alur lengkap dari Alice ke Bob, langkah demi langkah)
  python -m secureshare toy         (contoh perhitungan kurva dari slide kuliah)
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from pathlib import Path

from . import ecdsa
from .ecc import P256, TOY_E11, Point, scalar_mult, scalar_mult_double_and_add
from .ecdh import ecdh_shared_secret, hkdf_sha256
from .keys import (
    generate_private_key,
    is_private_key_encrypted,
    load_private_key,
    load_public_key,
    save_private_key,
    save_public_key,
)
from .protocol import SecureShareError, decrypt_file, dump_package, encrypt_file, load_package


def _short(h: str, n: int = 24) -> str:
    return h if len(h) <= 2 * n else f"{h[:n]}...{h[-8:]}"


def _load_priv(path: str):
    pw = None
    if is_private_key_encrypted(path):
        pw = getpass.getpass(f"Password untuk {path}: ")
    return load_private_key(path, pw)


# ---------------------------------------------------------------------------
def cmd_keygen(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    pw = None
    if args.protect:
        pw = getpass.getpass("Password kunci privat: ")
        if pw != getpass.getpass("Ulangi password: "):
            print("Password tidak sama.")
            return 1
    priv = generate_private_key(P256)
    pub = priv.public_key
    save_private_key(priv, out / f"{args.name}.key", args.name, pw)
    save_public_key(pub, out / f"{args.name}.pub", args.name)
    print(f"Pasangan kunci '{args.name}' dibuat pada kurva {P256.name}")
    print(f"    Kunci privat : {out / (args.name + '.key')}  {'(terenkripsi scrypt+AES-GCM)' if pw else '(JANGAN DIBAGIKAN)'}")
    print(f"    Kunci publik : {out / (args.name + '.pub')}")
    print(f"    Fingerprint  : {pub.fingerprint()}")
    return 0


def cmd_send(args) -> int:
    priv, name = _load_priv(args.key)
    rcpt, rname = load_public_key(args.to)
    data = Path(args.infile).read_bytes()
    t0 = time.perf_counter()
    pkg = encrypt_file(priv, rcpt, data, args.infile)
    dt = (time.perf_counter() - t0) * 1000
    Path(args.out).write_text(dump_package(pkg))
    print(f"File '{args.infile}' ({len(data)} byte) dienkripsi untuk {rname} dan ditandatangani oleh {name}")
    print(f"    Paket        : {args.out}")
    print(f"    Fingerprint penerima : {rcpt.fingerprint()}")
    print(f"    Waktu proses : {dt:.1f} ms")
    return 0


def cmd_receive(args) -> int:
    priv, name = _load_priv(args.key)
    sender, sname = load_public_key(getattr(args, "from"))
    pkg = load_package(Path(args.infile).read_text())
    try:
        res = decrypt_file(priv, sender, pkg, max_age_seconds=args.max_age)
    except SecureShareError as exc:
        print(f"PAKET DITOLAK: {exc}")
        return 2
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / res.filename
    target.write_bytes(res.data)
    print(f"Tanda tangan ECDSA valid, pengirim terverifikasi: {sname}")
    print(f"    Fingerprint pengirim : {res.sender_fingerprint}")
    print(f"    Dikirim pada         : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(res.timestamp))}")
    print(f"File didekripsi ({len(res.data)} byte) dan disimpan ke {target}")
    return 0


def cmd_inspect(args) -> int:
    pkg = load_package(Path(args.infile).read_text())
    h = dict(pkg["header"])
    for k in ("sender_pub", "recipient_pub", "ephemeral_pub"):
        h[k] = _short(h[k])
    print(json.dumps(h, indent=2))
    print(f"ciphertext : {len(pkg['ciphertext'])} karakter base64")
    print(f"signature  : {_short(pkg['signature'])}")
    return 0


def cmd_fingerprint(args) -> int:
    pub, name = load_public_key(args.pub)
    print(f"{name}: {pub.fingerprint()}")
    return 0


# ---------------------------------------------------------------------------
def cmd_demo(args) -> int:
    line = "=" * 70
    print(line)
    print(" DEMO SECURESHARE: transfer file aman dengan ECDH + ECDSA (P-256)")
    print(line)
    c = P256
    print(f"\n[0] Parameter domain kurva {c.name}: y^2 = x^3 + ax + b mod p")
    print(f"    p = {_short(hex(c.p))}")
    print(f"    n = {_short(hex(c.n))}  (orde titik basis G)")
    print(f"    G = ({_short(hex(c.gx))}, {_short(hex(c.gy))})")

    print("\n[1] Pembangkitan kunci identitas  (d acak, Q = d*G)")
    alice, bob = generate_private_key(), generate_private_key()
    QA, QB = alice.public_key, bob.public_key
    print(f"    Alice d_A = {_short(hex(alice.d))}")
    print(f"          Q_A.x = {_short(hex(QA.Q.x))}   fingerprint {QA.fingerprint()}")
    print(f"    Bob   d_B = {_short(hex(bob.d))}")
    print(f"          Q_B.x = {_short(hex(QB.Q.x))}   fingerprint {QB.fingerprint()}")

    message = (args.message or "Laporan keuangan Q4: saldo Rp 1.250.000.000 - RAHASIA").encode()
    print(f"\n[2] File yang dikirim Alice: {message.decode()!r}")

    print("\n[3] ECDH: Alice membuat kunci efemeral e, E = e*G")
    eph = generate_private_key()
    zA = ecdh_shared_secret(eph, QB)
    zB = ecdh_shared_secret(bob, eph.public_key)
    print(f"    Alice menghitung Z = e * Q_B, x = {_short(zA.hex())}")
    print(f"    Bob   menghitung Z = d_B * E, x = {_short(zB.hex())}")
    print(f"    Shared secret sama? {'YA' if zA == zB else 'TIDAK'}  (karena e*d_B*G = d_B*e*G)")
    k = hkdf_sha256(zA, b"demo-salt", b"SecureShare-v1", 32)
    print(f"    K_enc = HKDF-SHA256(Z) = {_short(k.hex())}")

    print("\n[4] Enkripsi AES-256-GCM + tanda tangan ECDSA oleh Alice")
    pkg = encrypt_file(alice, QB, message, "laporan_q4.txt")
    print(f"    ciphertext (base64) = {_short(pkg['ciphertext'], 30)}")
    r, s = ecdsa.decode_signature(bytes.fromhex(pkg["signature"]), c)
    print(f"    signature r = {_short(hex(r))}")
    print(f"              s = {_short(hex(s))}")

    print("\n[5] Bob menerima paket, memverifikasi, lalu mendekripsi")
    res = decrypt_file(bob, QA, pkg)
    print(f"    Tanda tangan VALID, isi file: {res.data.decode()!r}")

    print("\n[6] Skenario serangan")
    tampered = json.loads(json.dumps(pkg))
    ct = bytearray(__import__("base64").b64decode(tampered["ciphertext"]))
    ct[0] ^= 0x01
    tampered["ciphertext"] = __import__("base64").b64encode(bytes(ct)).decode()
    for label, fn in [
        ("Mallory mengubah 1 bit ciphertext", lambda: decrypt_file(bob, QA, tampered)),
        ("Mallory menyamar jadi Alice (kunci sendiri)",
         lambda: decrypt_file(bob, QA, encrypt_file(generate_private_key(), QB, b"palsu", "x.txt"))),
        ("Eve (bukan penerima) mencoba membuka paket",
         lambda: decrypt_file(generate_private_key(), QA, pkg)),
    ]:
        try:
            fn()
            print(f"    GAGAL DICEGAH: {label}")
        except SecureShareError as exc:
            print(f"    {label}: ditolak ({exc})")
    print("\n" + line)
    return 0


def cmd_toy(args) -> int:
    c = TOY_E11
    print("Kurva contoh dari slide: y^2 = x^3 + x + 6 mod 11")
    pts = [(x, y) for x in range(c.p) for y in range(c.p) if c.is_on_curve(x, y)]
    print(f"Titik-titik ({len(pts)} titik + O = {len(pts) + 1} elemen):")
    print("   " + ", ".join(f"({x},{y})" for x, y in pts))
    P, Q = Point(c, 2, 4), Point(c, 5, 9)
    print(f"P = {P}, Q = {Q}")
    print(f"P + Q = {P + Q}    (slide: R(8, 8))")
    print(f"2P    = {P.double()}    (slide: R(5, 9))")
    G = c.G
    print(f"\nKelipatan titik basis G = {G} dengan double-and-add:")
    for k in range(1, c.n + 1):
        print(f"   {k:2d}G = {scalar_mult_double_and_add(k, G)}")
    a, b = 3, 9
    A, B = scalar_mult(a, G), scalar_mult(b, G)
    print(f"\nECDH mini: a={a}, b={b}, A = aG = {A}, B = bG = {B}")
    print(f"   Alice: a*B = {scalar_mult(a, B)}   Bob: b*A = {scalar_mult(b, A)}")
    return 0


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secureshare", description="Transfer file aman dengan ECDH + ECDSA (P-256)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="buat pasangan kunci")
    s.add_argument("--name", required=True)
    s.add_argument("--out", default="keys")
    s.add_argument("--protect", action="store_true", help="lindungi kunci privat dengan password")
    s.set_defaults(func=cmd_keygen)

    s = sub.add_parser("send", help="enkripsi + tanda tangani file")
    s.add_argument("--key", required=True, help="kunci privat pengirim (.key)")
    s.add_argument("--to", required=True, help="kunci publik penerima (.pub)")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out", required=True)
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("receive", help="verifikasi + dekripsi paket")
    s.add_argument("--key", required=True, help="kunci privat penerima (.key)")
    s.add_argument("--from", required=True, help="kunci publik pengirim yang dipercaya (.pub)")
    s.add_argument("--in", dest="infile", required=True)
    s.add_argument("--out-dir", default="inbox")
    s.add_argument("--max-age", type=int, default=None, help="tolak paket lebih tua dari N detik")
    s.set_defaults(func=cmd_receive)

    s = sub.add_parser("inspect", help="tampilkan isi header paket")
    s.add_argument("--in", dest="infile", required=True)
    s.set_defaults(func=cmd_inspect)

    s = sub.add_parser("fingerprint", help="tampilkan fingerprint kunci publik")
    s.add_argument("--pub", required=True)
    s.set_defaults(func=cmd_fingerprint)

    s = sub.add_parser("demo", help="demo lengkap dari Alice ke Bob")
    s.add_argument("--message", default=None)
    s.set_defaults(func=cmd_demo)

    s = sub.add_parser("toy", help="contoh kurva kecil dari slide")
    s.set_defaults(func=cmd_toy)
    return p


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
