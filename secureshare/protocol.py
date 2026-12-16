"""
Protokol SecureShare v1: transfer file aman berbasis ECC.

Pengirim: Alice (kunci identitas d_A, Q_A). Penerima: Bob (d_B, Q_B).
  1. Bangkitkan kunci efemeral e (acak, sekali pakai), E = e*G
  2. ECDH: Z = e * Q_B, ambil koordinat x
  3. K_enc = HKDF-SHA256(Z.x, salt, info = "SecureShare-v1" || E || Q_B)
  4. C = AES-256-GCM(K_enc, nonce, file, AAD = header)
  5. sig = ECDSA_sign(d_A, SHA-256(header || C))
  6. Kirim paket JSON {header, C, sig}

PENERIMA
  1. Pastikan Q_A di paket == kunci publik Alice yang dipercaya (pinned)
  2. Pastikan Q_B di paket == kunci publik sendiri
  3. Verifikasi ECDSA sig dengan Q_A (autentikasi dan integritas)
  4. Validasi E berada di kurva, Z = d_B * E   (= e*d_B*G = e*Q_B)
  5. Turunkan K_enc yang sama, dekripsi AES-GCM (kerahasiaan dan integritas)
"""

from __future__ import annotations

import base64
import json
import os
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import ecdsa
from .ecdh import ecdh_shared_secret, hkdf_sha256
from .keys import PrivateKey, PublicKey, generate_private_key

FORMAT = "SecureShare-v1"


class SecureShareError(Exception):
    """Paket ditolak (gagal autentikasi, integritas, atau format)."""


@dataclass
class ReceivedFile:
    filename: str
    data: bytes
    timestamp: int
    sender_fingerprint: str


def _header_bytes(header: dict) -> bytes:
    # Serialisasi kanonik agar pengirim dan penerima menghasilkan byte identik.
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def _derive_key(z: bytes, salt: bytes, eph: bytes, recipient: bytes) -> bytes:
    return hkdf_sha256(z, salt, FORMAT.encode() + eph + recipient, 32)


def encrypt_file(
    sender: PrivateKey,
    recipient: PublicKey,
    data: bytes,
    filename: str,
    timestamp: int | None = None,
    trace: dict | None = None,
) -> dict:
    """`trace` (opsional): dict yang diisi nilai perantara untuk keperluan edukasi/demo."""
    curve = sender.curve
    if recipient.curve != curve:
        raise ValueError("Kurva pengirim dan penerima berbeda")

    eph = generate_private_key(curve)          # e (efemeral)
    eph_pub = eph.public_key.to_bytes()        # E = eG
    rcpt_pub = recipient.to_bytes()
    z = ecdh_shared_secret(eph, recipient)     # x(e * Q_B)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(z, salt, eph_pub, rcpt_pub)

    header = {
        "format": FORMAT,
        "curve": curve.name,
        "filename": os.path.basename(filename),
        "timestamp": int(time.time()) if timestamp is None else timestamp,
        "sender_pub": sender.public_key.to_bytes().hex(),
        "recipient_pub": rcpt_pub.hex(),
        "ephemeral_pub": eph_pub.hex(),
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "cipher": "AES-256-GCM",
        "kdf": "HKDF-SHA256",
        "signature_alg": "ECDSA-SHA256",
    }
    hb = _header_bytes(header)
    ciphertext = AESGCM(key).encrypt(nonce, data, hb)
    sig = ecdsa.sign(sender, hb + ciphertext)
    if trace is not None:
        trace.update({
            "ephemeral_priv": hex(eph.d),
            "ephemeral_pub": eph_pub.hex(),
            "shared_secret_x": z.hex(),
            "aes_key": key.hex(),
            "salt": salt.hex(),
            "nonce": nonce.hex(),
            "header_sha256": __import__("hashlib").sha256(hb).hexdigest(),
            "signature_r": hex(sig[0]),
            "signature_s": hex(sig[1]),
            "plaintext_bytes": len(data),
            "ciphertext_bytes": len(ciphertext),
        })
    return {
        "header": header,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "signature": ecdsa.encode_signature(sig, curve).hex(),
    }


def decrypt_file(
    recipient: PrivateKey,
    trusted_sender: PublicKey,
    package: dict,
    max_age_seconds: int | None = None,
    now: int | None = None,
    trace: dict | None = None,
) -> ReceivedFile:
    """`trace` (opsional): dict yang diisi hasil tiap tahap pemeriksaan (untuk tampilan web)."""
    curve = recipient.curve
    steps = trace.setdefault("steps", []) if trace is not None else []

    def ok(name: str, detail: str = "") -> None:
        steps.append({"step": name, "ok": True, "detail": detail})

    def fail(name: str, msg: str):
        steps.append({"step": name, "ok": False, "detail": msg})
        return SecureShareError(msg)

    try:
        header = package["header"]
        ciphertext = base64.b64decode(package["ciphertext"], validate=True)
        sig_bytes = bytes.fromhex(package["signature"])
        if header["format"] != FORMAT or header["curve"] != curve.name:
            raise fail("Format paket", "Format atau kurva paket tidak didukung")
        sender_pub = PublicKey.from_bytes(curve, bytes.fromhex(header["sender_pub"]))
        rcpt_pub_bytes = bytes.fromhex(header["recipient_pub"])
        eph_pub_bytes = bytes.fromhex(header["ephemeral_pub"])
        salt = bytes.fromhex(header["salt"])
        nonce = bytes.fromhex(header["nonce"])
    except SecureShareError:
        raise
    except (KeyError, ValueError, TypeError) as exc:
        raise fail("Format paket", f"Paket rusak / format tidak valid: {exc}") from None
    ok("Format paket", f"{FORMAT}, kurva {curve.name}")

    # 1. Kunci pengirim harus sama dengan kunci yang dipercaya (anti-MITM)
    if sender_pub != trusted_sender:
        raise fail("Kunci pengirim dipercaya", "Kunci publik pengirim tidak sesuai dengan kunci yang dipercaya")
    ok("Kunci pengirim dipercaya", f"fingerprint {sender_pub.fingerprint()}")
    # 2. Paket harus ditujukan ke kita
    if rcpt_pub_bytes != recipient.public_key.to_bytes():
        raise fail("Paket untuk penerima ini", "Paket ini tidak ditujukan untuk kunci penerima ini")
    ok("Paket untuk penerima ini", "Q_B pada header = kunci publik penerima")
    # 3. Verifikasi tanda tangan ECDSA atas header || ciphertext
    hb = _header_bytes(header)
    try:
        sig = ecdsa.decode_signature(sig_bytes, curve)
    except ValueError as exc:
        raise fail("Verifikasi ECDSA", str(exc)) from None
    if not ecdsa.verify(trusted_sender, hb + ciphertext, sig):
        raise fail("Verifikasi ECDSA", "Tanda tangan ECDSA TIDAK VALID: paket dipalsukan atau diubah")
    ok("Verifikasi ECDSA", f"x(u1G + u2Q_A) mod n sama dengan r = {hex(sig[0])[:18]}...")
    # 4. Cek kesegaran (opsional, mitigasi replay)
    if max_age_seconds is not None:
        now = int(time.time()) if now is None else now
        if abs(now - int(header["timestamp"])) > max_age_seconds:
            raise fail("Cek kesegaran", "Paket kedaluwarsa (kemungkinan replay)")
        ok("Cek kesegaran", f"umur paket ≤ {max_age_seconds} detik")
    # 5. ECDH + dekripsi
    try:
        eph_pub = PublicKey.from_bytes(curve, eph_pub_bytes)  # validasi titik
    except ValueError as exc:
        raise fail("Validasi kunci efemeral E", f"Kunci efemeral tidak valid: {exc}") from None
    ok("Validasi kunci efemeral E", "E berada pada kurva P-256 dan bukan titik O")
    z = ecdh_shared_secret(recipient, eph_pub)
    key = _derive_key(z, salt, eph_pub_bytes, rcpt_pub_bytes)
    ok("ECDH + HKDF", f"Z = d_B × E, x = {z.hex()[:24]}..., K = {key.hex()[:24]}...")
    if trace is not None:
        trace.update({"shared_secret_x": z.hex(), "aes_key": key.hex()})
    try:
        data = AESGCM(key).decrypt(nonce, ciphertext, hb)
    except InvalidTag:
        raise fail("Dekripsi AES-256-GCM", "Dekripsi gagal: tag autentikasi AES-GCM tidak cocok") from None
    ok("Dekripsi AES-256-GCM", f"{len(data)} byte, tag GCM valid")
    return ReceivedFile(header["filename"], data, int(header["timestamp"]), sender_pub.fingerprint())


def dump_package(package: dict) -> str:
    return json.dumps(package, indent=2)


def load_package(text: str) -> dict:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise SecureShareError(f"Paket bukan JSON yang valid: {exc}") from None
