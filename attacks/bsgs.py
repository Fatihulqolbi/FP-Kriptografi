"""
Serangan brute-force terhadap ECDLP (Elliptic Curve Discrete Logarithm Problem)
dengan algoritma BABY-STEP GIANT-STEP (BSGS, Shanks).

Diberikan G dan Q = dG, cari d.  Kompleksitas O(sqrt(n)) waktu dan memori.
  m = ceil(sqrt(N))
  baby step : simpan jG untuk j = 0..m-1
  giant step: hitung Q - i(mG) untuk i = 0..m-1, cari yang ada di tabel
  -> d = i*m + j

Percobaan dilakukan pada kurva acak berukuran kecil (16-36 bit), lalu waktunya
diekstrapolasi ke P-256 (n ~ 2^256 -> ~2^128 operasi) untuk menunjukkan
bahwa kunci 256-bit tidak dapat dipecahkan dengan cara ini.

Jalankan:  python -m attacks.bsgs   (opsional: --max-bits 36)
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path

from secureshare.ecc import Curve, Point, _ladder as scalar_mult, point_add


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_curve(bits: int, rnd: random.Random) -> tuple[Curve, Point]:
    """Kurva acak y^2 = x^3 + ax + b mod p dengan p prima, p = 3 mod 4."""
    while True:
        p = rnd.getrandbits(bits) | (1 << (bits - 1)) | 3
        if is_probable_prime(p):
            break
    while True:
        a, b = rnd.randrange(p), rnd.randrange(p)
        if (4 * a ** 3 + 27 * b ** 2) % p == 0:
            continue
        x = rnd.randrange(p)
        rhs = (x ** 3 + a * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if y * y % p != rhs:
            continue
        # Orde grup belum diketahui -> pakai batas Hasse sebagai n (hanya untuk BSGS)
        n_bound = p + 1 + 2 * math.isqrt(p) + 1
        curve = Curve(f"rand{bits}", p, a, b, x, y, n_bound)
        return curve, Point(curve, x, y)


def bsgs(G: Point, Q: Point, N: int) -> int | None:
    m = math.isqrt(N) + 1
    table = {}
    R = Point.infinity(G.curve)
    for j in range(m):
        table.setdefault((R.x, R.y), j)
        R = point_add(R, G)
    mG = scalar_mult(m, G)
    neg_mG = -mG
    gamma = Q
    for i in range(m):
        j = table.get((gamma.x, gamma.y))
        if j is not None:
            return i * m + j
        gamma = point_add(gamma, neg_mG)
    return None


def main(max_bits: int = 36) -> dict:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print("=" * 70)
    print(" SERANGAN BRUTE-FORCE ECDLP: BABY-STEP GIANT-STEP")
    print("=" * 70)
    rnd = random.Random(2026)
    rows = []
    print(f"{'bit':>4} | {'p':>14} | {'d rahasia':>14} | {'d ditemukan':>14} | {'waktu (s)':>10}")
    print("-" * 70)
    for bits in range(16, max_bits + 1, 4):
        curve, G = random_curve(bits, rnd)
        d = rnd.randrange(1, curve.p)
        Q = scalar_mult(d, G)
        t0 = time.perf_counter()
        found = bsgs(G, Q, curve.n)
        dt = time.perf_counter() - t0
        ok = found is not None and scalar_mult(found, G) == Q
        rows.append({"bits": bits, "p": curve.p, "time_s": dt, "success": ok})
        print(f"{bits:>4} | {curve.p:>14} | {d:>14} | {str(found):>14} | {dt:>10.3f}  {'OK' if ok else 'GAGAL'}")

    print("Catatan: d ditemukan = d mod ord(G); keduanya kunci setara karena d'*G = d*G = Q.")

    # Ekstrapolasi: waktu ~ c * 2^(bits/2)
    last = rows[-1]
    c = last["time_s"] / 2 ** (last["bits"] / 2)
    year = 365.25 * 24 * 3600
    extrap = {}
    print("\nEkstrapolasi (waktu ~ 2^(bit/2), memori juga ~ 2^(bit/2) titik):")
    for bits in (64, 128, 160, 256):
        t = c * 2 ** (bits / 2)
        extrap[bits] = t
        print(f"   kurva {bits:>3}-bit : ~{t:.3e} detik = ~{t / year:.3e} tahun")
    print("   (umur alam semesta ~1.38e10 tahun)")
    print("=" * 70)
    return {"experiments": rows, "extrapolated_seconds": extrap}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-bits", type=int, default=36)
    res = main(ap.parse_args().max_bits)
    Path("results").mkdir(exist_ok=True)
    Path("results/bsgs.json").write_text(json.dumps(res, indent=2))
