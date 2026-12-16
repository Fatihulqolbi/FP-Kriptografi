"""
Elliptic Curve Diffie-Hellman (ECDH) + HKDF.

Publik : kurva E dan titik basis G
Rahasia: a (milik Alice), b (milik Bob)
Alice mengirim A = aG, Bob mengirim B = bG
Alice menghitung K = a(bG), Bob menghitung K = b(aG). Hasilnya sama karena ab = ba.

Koordinat x dari K (shared secret) TIDAK dipakai langsung sebagai kunci AES,
melainkan diturunkan dulu dengan HKDF-SHA256 (RFC 5869).
"""

from __future__ import annotations

import hashlib
import hmac

from .ecc import scalar_mult
from .keys import PrivateKey, PublicKey


def ecdh_shared_secret(priv: PrivateKey, peer_pub: PublicKey) -> bytes:
    """Mengembalikan koordinat x dari d * Q_peer (byte big-endian)."""
    if priv.curve != peer_pub.curve:
        raise ValueError("Kurva kunci tidak sama")
    K = scalar_mult(priv.d, peer_pub.Q)
    if K.is_infinity:
        raise ValueError("Shared secret adalah titik O (kunci publik tidak valid)")
    return K.x.to_bytes(priv.curve.byte_len, "big")


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF (RFC 5869) dengan HMAC-SHA256.
    Extract : PRK = HMAC(salt, IKM)
    Expand  : T(i) = HMAC(PRK, T(i-1) || info || i)
    """
    if length > 255 * 32:
        raise ValueError("Panjang output HKDF terlalu besar")
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm, t = b"", b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]
