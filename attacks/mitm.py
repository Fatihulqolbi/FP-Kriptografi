"""
Simulasi serangan MAN-IN-THE-MIDDLE (MITM) pada ECDH.

Skenario A - ECDH TANPA autentikasi:
    Alice --A=aG--> [Mallory] --M=mG--> Bob
    Alice <--M=mG-- [Mallory] <--B=bG-- Bob
    Mallory punya kunci bersama K1 = m*A dengan Alice dan K2 = m*B dengan Bob,
    sehingga dapat membaca dan mengubah semua file lalu meneruskannya.

Skenario B - SecureShare (ECDH + ECDSA + kunci publik pinned/fingerprint):
    Setiap paket ditandatangani dengan kunci identitas Alice. Mallory tidak
    memiliki d_A sehingga tidak dapat membuat tanda tangan valid atas
    kunci efemeral/ciphertext buatannya.

Jalankan:  python -m attacks.mitm
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from secureshare import ecdsa
from secureshare.ecc import P256
from secureshare.ecdh import ecdh_shared_secret, hkdf_sha256
from secureshare.keys import generate_private_key
from secureshare.protocol import SecureShareError, _header_bytes, decrypt_file, encrypt_file


def _kdf(z: bytes) -> bytes:
    return hkdf_sha256(z, b"", b"plain-ecdh", 32)


def scenario_unauthenticated() -> bool:
    print("\n--- Skenario A: ECDH tanpa autentikasi ---")
    alice, bob, mallory = generate_private_key(), generate_private_key(), generate_private_key()
    # Mallory mencegat dan mengganti kunci publik di kedua arah
    key_alice_side = _kdf(ecdh_shared_secret(alice, mallory.public_key))   # Alice kira ini kunci dengan Bob
    key_bob_side = _kdf(ecdh_shared_secret(bob, mallory.public_key))       # Bob kira ini kunci dengan Alice
    m_k1 = _kdf(ecdh_shared_secret(mallory, alice.public_key))
    m_k2 = _kdf(ecdh_shared_secret(mallory, bob.public_key))
    print(f"    Kunci Alice   = {key_alice_side.hex()[:32]}...  == kunci Mallory-1? {key_alice_side == m_k1}")
    print(f"    Kunci Bob     = {key_bob_side.hex()[:32]}...  == kunci Mallory-2? {key_bob_side == m_k2}")

    secret = b"PIN brankas: 482913"
    nonce = os.urandom(12)
    ct = AESGCM(key_alice_side).encrypt(nonce, secret, None)
    stolen = AESGCM(m_k1).decrypt(nonce, ct, None)
    print(f"    Mallory mendekripsi file Alice: {stolen.decode()!r}")
    modified = b"PIN brankas: 000000"
    n2 = os.urandom(12)
    ct2 = AESGCM(m_k2).encrypt(n2, modified, None)
    got = AESGCM(key_bob_side).decrypt(n2, ct2, None)
    print(f"    Bob menerima (sudah diubah Mallory): {got.decode()!r}. Bob tidak menyadarinya.")
    return stolen == secret and got == modified


def scenario_secureshare() -> dict:
    print("\n--- Skenario B: SecureShare (ECDH + ECDSA + kunci pinned) ---")
    alice, bob, mallory = generate_private_key(), generate_private_key(), generate_private_key()
    pkg = encrypt_file(alice, bob.public_key, b"PIN brankas: 482913", "pin.txt")
    results = {}

    # B1: Mallory tidak bisa membaca: paket dienkripsi untuk Q_B, Mallory tidak punya d_B
    eph = bytes.fromhex(pkg["header"]["ephemeral_pub"])
    from secureshare.keys import PublicKey

    z_wrong = ecdh_shared_secret(mallory, PublicKey.from_bytes(P256, eph))
    from secureshare.protocol import _derive_key

    k_wrong = _derive_key(z_wrong, bytes.fromhex(pkg["header"]["salt"]), eph, bytes.fromhex(pkg["header"]["recipient_pub"]))
    try:
        AESGCM(k_wrong).decrypt(bytes.fromhex(pkg["header"]["nonce"]), base64.b64decode(pkg["ciphertext"]),
                                _header_bytes(pkg["header"]))
        results["mallory_cannot_read"] = False
    except InvalidTag:
        results["mallory_cannot_read"] = True
    print(f"    B1 Mallory mencoba mendekripsi paket yang dicegat  : {'GAGAL (aman)' if results['mallory_cannot_read'] else 'BERHASIL'}")

    # B2: Mallory mengganti isi + kunci efemeral dengan miliknya (seperti skenario A)
    forged = encrypt_file(mallory, bob.public_key, b"PIN brankas: 000000", "pin.txt")
    forged["header"]["sender_pub"] = alice.public_key.to_bytes().hex()  # mengaku sebagai Alice
    try:
        decrypt_file(bob, alice.public_key, forged)
        results["substitution_rejected"] = False
    except SecureShareError as exc:
        results["substitution_rejected"] = True
        print(f"    B2 Mallory mengganti isi & kunci efemeral          : DITOLAK ({exc})")

    # B3: Mallory mencampur header asli Alice dengan ciphertext buatannya
    mixed = copy.deepcopy(pkg)
    mixed["header"]["ephemeral_pub"] = forged["header"]["ephemeral_pub"]
    mixed["ciphertext"] = forged["ciphertext"]
    try:
        decrypt_file(bob, alice.public_key, mixed)
        results["splice_rejected"] = False
    except SecureShareError as exc:
        results["splice_rejected"] = True
        print(f"    B3 Mallory menyambung tanda tangan asli ke data lain: DITOLAK ({exc})")

    # B4: Mallory memberi Bob kunci publik palsu "milik Alice", fingerprint-nya berbeda
    print(f"    B4 Fingerprint Alice asli : {alice.public_key.fingerprint()}")
    print(f"       Fingerprint palsu      : {mallory.public_key.fingerprint()}")
    print("       Bob mencocokkan fingerprint lewat jalur lain (tatap muka / telepon) dan menolak kunci palsu")
    results["fingerprint_differs"] = alice.public_key.fingerprint() != mallory.public_key.fingerprint()
    return results


def main() -> dict:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    print("=" * 70)
    print(" SIMULASI SERANGAN: MAN-IN-THE-MIDDLE PADA ECDH")
    print("=" * 70)
    a = scenario_unauthenticated()
    b = scenario_secureshare()
    print("=" * 70)
    return {"unauthenticated_ecdh_broken": a, **b}


if __name__ == "__main__":
    res = main()
    Path("results").mkdir(exist_ok=True)
    Path("results/mitm.json").write_text(json.dumps(res, indent=2))
