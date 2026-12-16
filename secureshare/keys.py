"""
Pembangkitan, penyimpanan, dan pemuatan pasangan kunci ECC.

Kunci privat d : bilangan bulat acak 1 <= d <= n-1
Kunci publik Q : Q = d * G
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from .ecc import P256, Curve, Point, decode_point, encode_point, get_curve, scalar_mult


@dataclass
class PrivateKey:
    curve: Curve
    d: int

    @cached_property
    def public_key(self) -> "PublicKey":
        return PublicKey(self.curve, scalar_mult(self.d, self.curve.G))


@dataclass
class PublicKey:
    curve: Curve
    Q: Point

    def to_bytes(self, compressed: bool = False) -> bytes:
        return encode_point(self.Q, compressed)

    @classmethod
    def from_bytes(cls, curve: Curve, data: bytes) -> "PublicKey":
        return cls(curve, decode_point(curve, data))

    def fingerprint(self) -> str:
        """Sidik jari kunci publik (SHA-256, 16 byte pertama, format XX:XX:..).
        Dipakai untuk verifikasi kunci di luar jalur (out-of-band) agar
        tidak tertipu serangan man-in-the-middle."""
        h = hashlib.sha256(self.to_bytes()).hexdigest()[:32].upper()
        return ":".join(h[i : i + 4] for i in range(0, 32, 4))

    def __eq__(self, other) -> bool:
        return isinstance(other, PublicKey) and self.Q == other.Q


def generate_private_key(curve: Curve = P256) -> PrivateKey:
    """d dipilih acak seragam di [1, n-1] memakai CSPRNG sistem operasi."""
    d = secrets.randbelow(curve.n - 1) + 1
    return PrivateKey(curve, d)


# ---------------------------------------------------------------------------
# Penyimpanan ke file (JSON). Kunci privat dapat dilindungi password:
# kunci enkripsi diturunkan dengan scrypt, lalu d dienkripsi AES-256-GCM.
# ---------------------------------------------------------------------------
_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)


def _kek(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)


def save_private_key(key: PrivateKey, path: str | Path, name: str, password: str | None = None) -> None:
    d_bytes = key.d.to_bytes(key.curve.byte_len, "big")
    obj = {"type": "SecureShare-private-key", "name": name, "curve": key.curve.name}
    if password:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        salt, nonce = os.urandom(16), os.urandom(12)
        ct = AESGCM(_kek(password, salt)).encrypt(nonce, d_bytes, name.encode())
        obj["encryption"] = {"kdf": "scrypt", **{k: v for k, v in _SCRYPT.items() if k != "dklen"},
                             "salt": salt.hex(), "nonce": nonce.hex(), "cipher": "AES-256-GCM"}
        obj["private_key"] = ct.hex()
    else:
        obj["encryption"] = None
        obj["private_key"] = d_bytes.hex()
    Path(path).write_text(json.dumps(obj, indent=2))


def load_private_key(path: str | Path, password: str | None = None) -> tuple[PrivateKey, str]:
    obj = json.loads(Path(path).read_text())
    if obj.get("type") != "SecureShare-private-key":
        raise ValueError("Bukan file kunci privat SecureShare")
    curve = get_curve(obj["curve"])
    raw = bytes.fromhex(obj["private_key"])
    enc = obj.get("encryption")
    if enc:
        if not password:
            raise ValueError("Kunci privat ini dilindungi password")
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            raw = AESGCM(_kek(password, bytes.fromhex(enc["salt"]))).decrypt(
                bytes.fromhex(enc["nonce"]), raw, obj["name"].encode()
            )
        except InvalidTag:
            raise ValueError("Password salah") from None
    d = int.from_bytes(raw, "big")
    if not 1 <= d < curve.n:
        raise ValueError("Kunci privat di luar rentang [1, n-1]")
    return PrivateKey(curve, d), obj["name"]


def is_private_key_encrypted(path: str | Path) -> bool:
    return bool(json.loads(Path(path).read_text()).get("encryption"))


def save_public_key(key: PublicKey, path: str | Path, name: str) -> None:
    obj = {
        "type": "SecureShare-public-key",
        "name": name,
        "curve": key.curve.name,
        "public_key": key.to_bytes().hex(),
        "fingerprint": key.fingerprint(),
    }
    Path(path).write_text(json.dumps(obj, indent=2))


def load_public_key(path: str | Path) -> tuple[PublicKey, str]:
    obj = json.loads(Path(path).read_text())
    if obj.get("type") != "SecureShare-public-key":
        raise ValueError("Bukan file kunci publik SecureShare")
    curve = get_curve(obj["curve"])
    return PublicKey.from_bytes(curve, bytes.fromhex(obj["public_key"])), obj["name"]
