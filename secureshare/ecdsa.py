"""
Elliptic Curve Digital Signature Algorithm (ECDSA) - FIPS 186-4 / SEC 1.

Pembangkitan tanda tangan untuk pesan m dengan kunci privat d:
  1. e = H(m) (SHA-256), dipotong menjadi bitlen(n) bit
  2. pilih nonce k di [1, n-1]   (di sini deterministik, RFC 6979)
  3. (x1, y1) = k * G ;  r = x1 mod n   (ulang bila r = 0)
  4. s = k^-1 (e + r*d) mod n         (ulang bila s = 0)
  5. tanda tangan = (r, s)

Verifikasi dengan kunci publik Q = dG:
  1. periksa 1 <= r, s <= n-1
  2. w = s^-1 mod n ; u1 = e*w mod n ; u2 = r*w mod n
  3. X = u1*G + u2*Q ; tolak bila X = O
  4. sah  <=>  x(X) mod n == r

Mengapa benar:  u1*G + u2*Q = (e*w + r*w*d) G = w(e + rd) G = k G.
"""

from __future__ import annotations

import hashlib
import hmac

from .ecc import Curve, point_add, scalar_mult
from .keys import PrivateKey, PublicKey


def _bits2int(data: bytes, qlen: int) -> int:
    x = int.from_bytes(data, "big")
    blen = len(data) * 8
    return x >> (blen - qlen) if blen > qlen else x


def hash_to_int(message: bytes, curve: Curve) -> int:
    return _bits2int(hashlib.sha256(message).digest(), curve.n.bit_length())


def rfc6979_nonce(d: int, h1: bytes, curve: Curve) -> int:
    """Nonce deterministik k = f(d, H(m)) menurut RFC 6979 bagian 3.2 (HMAC-SHA256).
    Menghilangkan ketergantungan pada RNG saat menandatangani sehingga
    nonce tidak mungkin berulang untuk pesan berbeda (mencegah serangan nonce reuse)."""
    n = curve.n
    qlen = n.bit_length()
    rolen = (qlen + 7) // 8

    def int2octets(x: int) -> bytes:
        return x.to_bytes(rolen, "big")

    def bits2octets(b: bytes) -> bytes:
        return int2octets(_bits2int(b, qlen) % n)

    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + int2octets(d) + bits2octets(h1), hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + int2octets(d) + bits2octets(h1), hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = _bits2int(T, qlen)
        if 1 <= k < n:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign_with_nonce(priv: PrivateKey, message: bytes, k: int) -> tuple[int, int]:
    """Tanda tangan dengan nonce k yang ditentukan pemanggil.
    HANYA untuk pengujian / simulasi serangan. Jangan dipakai di produksi."""
    c = priv.curve
    n = c.n
    e = hash_to_int(message, c)
    R = scalar_mult(k, c.G)
    r = R.x % n
    s = pow(k, -1, n) * (e + r * priv.d) % n
    if r == 0 or s == 0:
        raise ValueError("r atau s bernilai 0, pilih k lain")
    return r, s


def sign(priv: PrivateKey, message: bytes) -> tuple[int, int]:
    c = priv.curve
    k = rfc6979_nonce(priv.d, hashlib.sha256(message).digest(), c)
    return sign_with_nonce(priv, message, k)


def verify(pub: PublicKey, message: bytes, signature: tuple[int, int]) -> bool:
    c = pub.curve
    n = c.n
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False
    e = hash_to_int(message, c)
    w = pow(s, -1, n)
    u1 = e * w % n
    u2 = r * w % n
    X = point_add(scalar_mult(u1, c.G), scalar_mult(u2, pub.Q))
    if X.is_infinity:
        return False
    return X.x % n == r


# --- encoding tanda tangan: r || s (masing-masing panjang tetap) ------------
def encode_signature(sig: tuple[int, int], curve: Curve) -> bytes:
    L = (curve.n.bit_length() + 7) // 8
    return sig[0].to_bytes(L, "big") + sig[1].to_bytes(L, "big")


def decode_signature(data: bytes, curve: Curve) -> tuple[int, int]:
    L = (curve.n.bit_length() + 7) // 8
    if len(data) != 2 * L:
        raise ValueError("Panjang tanda tangan tidak valid")
    return int.from_bytes(data[:L], "big"), int.from_bytes(data[L:], "big")
