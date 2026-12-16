"""
Simulasi serangan ECDSA NONCE REUSE (kasus nyata: Sony PlayStation 3, 2010;
dompet Bitcoin Android dengan RNG lemah, 2013).

Jika dua pesan m1, m2 ditandatangani dengan nonce k yang SAMA:
    r1 = r2 = x(kG) mod n
    s1 = k^-1 (e1 + r d)     s2 = k^-1 (e2 + r d)
maka:
    s1 - s2 = k^-1 (e1 - e2)       =>  k = (e1 - e2) / (s1 - s2) mod n
    d = (s1 * k - e1) / r mod n    =>  KUNCI PRIVAT BOCOR

Mitigasi di SecureShare: nonce deterministik RFC 6979, k = HMAC_DRBG(d, H(m)),
sehingga pesan berbeda selalu menghasilkan k berbeda.

Jalankan:  python -m attacks.nonce_reuse
"""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

from secureshare import ecdsa
from secureshare.ecc import P256
from secureshare.keys import generate_private_key


def recover_private_key(m1: bytes, sig1, m2: bytes, sig2, n: int) -> tuple[int, int]:
    (r1, s1), (r2, s2) = sig1, sig2
    if r1 != r2:
        raise ValueError("r berbeda: nonce tidak dipakai ulang")
    e1 = ecdsa.hash_to_int(m1, P256)
    e2 = ecdsa.hash_to_int(m2, P256)
    k = (e1 - e2) * pow(s1 - s2, -1, n) % n
    d = (s1 * k - e1) * pow(r1, -1, n) % n
    return k, d


def main() -> dict:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    n = P256.n
    print("=" * 70)
    print(" SIMULASI SERANGAN: ECDSA NONCE REUSE")
    print("=" * 70)
    victim = generate_private_key()
    pub = victim.public_key
    print(f"Kunci privat korban (rahasia) d = {hex(victim.d)}")

    m1 = b"Saya menyetujui transfer Rp 100.000 ke Bob"
    m2 = b"Laporan mingguan tim keamanan"
    k = secrets.randbelow(n - 1) + 1  # implementasi buruk: k yang sama dipakai 2x
    sig1 = ecdsa.sign_with_nonce(victim, m1, k)
    sig2 = ecdsa.sign_with_nonce(victim, m2, k)
    print("\n[1] Penyerang mengumpulkan dua tanda tangan publik:")
    print(f"    m1 = {m1.decode()!r}\n       r = {hex(sig1[0])}\n       s = {hex(sig1[1])}")
    print(f"    m2 = {m2.decode()!r}\n       r = {hex(sig2[0])}\n       s = {hex(sig2[1])}")
    print(f"    r1 == r2 ?  {sig1[0] == sig2[0]}, nonce dipakai ulang terdeteksi")

    k_rec, d_rec = recover_private_key(m1, sig1, m2, sig2, n)
    print("\n[2] Pemulihan:")
    print(f"    k = (e1 - e2)/(s1 - s2) mod n = {hex(k_rec)}")
    print(f"    d = (s1*k - e1)/r       mod n = {hex(d_rec)}")
    ok = d_rec == victim.d
    print(f"    Kunci privat berhasil dipulihkan? {'YA' if ok else 'TIDAK'}")

    from secureshare.keys import PrivateKey

    forged_msg = b"Saya menyetujui transfer Rp 1.000.000.000 ke Mallory"
    forged = ecdsa.sign(PrivateKey(P256, d_rec), forged_msg)
    forged_ok = ecdsa.verify(pub, forged_msg, forged)
    print(f"\n[3] Penyerang memalsukan tanda tangan untuk: {forged_msg.decode()!r}")
    print(f"    Verifikasi dengan kunci publik korban: {'VALID (pemalsuan berhasil)' if forged_ok else 'tidak valid'}")

    s1 = ecdsa.sign(victim, m1)
    s2 = ecdsa.sign(victim, m2)
    print("\n[4] Dengan nonce deterministik RFC 6979 (dipakai SecureShare):")
    print(f"    r(m1) = {hex(s1[0])[:34]}...\n    r(m2) = {hex(s2[0])[:34]}...")
    try:
        recover_private_key(m1, s1, m2, s2, n)
        mitigated = False
    except ValueError as exc:
        mitigated = True
        print(f"    Serangan gagal: {exc}")

    result = {
        "private_key_recovered": ok,
        "forgery_valid": forged_ok,
        "rfc6979_mitigates": mitigated,
    }
    print("=" * 70)
    return result


if __name__ == "__main__":
    res = main()
    Path("results").mkdir(exist_ok=True)
    Path("results/nonce_reuse.json").write_text(json.dumps(res, indent=2))
