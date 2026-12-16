"""Pengujian protokol SecureShare end-to-end dan skenario manipulasi paket."""

import base64
import copy
import os
import tempfile
import unittest
from pathlib import Path

from secureshare import ecdsa
from secureshare.ecc import P256
from secureshare.keys import (
    generate_private_key,
    load_private_key,
    load_public_key,
    save_private_key,
    save_public_key,
)
from secureshare.protocol import SecureShareError, decrypt_file, encrypt_file


def _flip_ct(pkg):
    p = copy.deepcopy(pkg)
    ct = bytearray(base64.b64decode(p["ciphertext"]))
    ct[len(ct) // 2] ^= 0x01
    p["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    return p


class TestProtocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = generate_private_key()
        cls.bob = generate_private_key()
        cls.mallory = generate_private_key()
        cls.data = os.urandom(4096)
        cls.pkg = encrypt_file(cls.alice, cls.bob.public_key, cls.data, "rahasia.bin")

    def test_roundtrip(self):
        res = decrypt_file(self.bob, self.alice.public_key, self.pkg)
        self.assertEqual(res.data, self.data)
        self.assertEqual(res.filename, "rahasia.bin")

    def test_empty_and_large_files(self):
        for data in (b"", os.urandom(2 * 1024 * 1024)):
            pkg = encrypt_file(self.alice, self.bob.public_key, data, "f")
            self.assertEqual(decrypt_file(self.bob, self.alice.public_key, pkg).data, data)

    def test_ephemeral_key_is_fresh(self):
        p2 = encrypt_file(self.alice, self.bob.public_key, self.data, "rahasia.bin")
        self.assertNotEqual(p2["header"]["ephemeral_pub"], self.pkg["header"]["ephemeral_pub"])
        self.assertNotEqual(p2["ciphertext"], self.pkg["ciphertext"])

    def test_ciphertext_hides_plaintext(self):
        pkg = encrypt_file(self.alice, self.bob.public_key, b"A" * 1000, "a.txt")
        self.assertNotIn(b"AAAA", base64.b64decode(pkg["ciphertext"]))

    # --- serangan -------------------------------------------------------
    def assertRejected(self, pkg, receiver=None, sender_pub=None, **kw):
        with self.assertRaises(SecureShareError):
            decrypt_file(receiver or self.bob, sender_pub or self.alice.public_key, pkg, **kw)

    def test_tampered_ciphertext(self):
        self.assertRejected(_flip_ct(self.pkg))

    def test_tampered_filename(self):
        p = copy.deepcopy(self.pkg)
        p["header"]["filename"] = "virus.exe"
        self.assertRejected(p)

    def test_tampered_signature(self):
        p = copy.deepcopy(self.pkg)
        sig = bytearray(bytes.fromhex(p["signature"]))
        sig[-1] ^= 1
        p["signature"] = sig.hex()
        self.assertRejected(p)

    def test_impersonation_with_own_key(self):
        forged = encrypt_file(self.mallory, self.bob.public_key, b"palsu", "x")
        self.assertRejected(forged)

    def test_impersonation_header_swap(self):
        """Mallory menulis sender_pub = Alice tapi menandatangani dengan kuncinya sendiri."""
        forged = encrypt_file(self.mallory, self.bob.public_key, b"palsu", "x")
        forged["header"]["sender_pub"] = self.alice.public_key.to_bytes().hex()
        self.assertRejected(forged)

    def test_wrong_recipient(self):
        self.assertRejected(self.pkg, receiver=self.mallory)

    def test_ephemeral_key_substitution(self):
        """MITM mengganti kunci efemeral dengan miliknya, tanda tangan gagal."""
        p = copy.deepcopy(self.pkg)
        p["header"]["ephemeral_pub"] = self.mallory.public_key.to_bytes().hex()
        self.assertRejected(p)

    def test_mallory_resigns_modified_package(self):
        """Mallory memodifikasi lalu menandatangani ulang dengan kuncinya, ditolak (bukan kunci Alice)."""
        p = _flip_ct(self.pkg)
        p["header"]["sender_pub"] = self.mallory.public_key.to_bytes().hex()
        from secureshare.protocol import _header_bytes

        hb = _header_bytes(p["header"])
        sig = ecdsa.sign(self.mallory, hb + base64.b64decode(p["ciphertext"]))
        p["signature"] = ecdsa.encode_signature(sig, P256).hex()
        self.assertRejected(p)

    def test_invalid_curve_point(self):
        p = copy.deepcopy(self.pkg)
        p["header"]["ephemeral_pub"] = "04" + "00" * 63 + "01"
        self.assertRejected(p)

    def test_replay_old_package(self):
        old = encrypt_file(self.alice, self.bob.public_key, b"x", "x", timestamp=1_000_000)
        self.assertRejected(old, max_age_seconds=3600)

    def test_garbage_package(self):
        self.assertRejected({"header": {}, "ciphertext": "!!", "signature": "zz"})


class TestKeyFiles(unittest.TestCase):
    def test_save_load_plain_and_protected(self):
        priv = generate_private_key()
        with tempfile.TemporaryDirectory() as d:
            save_private_key(priv, Path(d) / "a.key", "alice")
            save_private_key(priv, Path(d) / "b.key", "alice", password="rahasia123")
            save_public_key(priv.public_key, Path(d) / "a.pub", "alice")
            self.assertEqual(load_private_key(Path(d) / "a.key")[0].d, priv.d)
            self.assertEqual(load_private_key(Path(d) / "b.key", "rahasia123")[0].d, priv.d)
            self.assertEqual(load_public_key(Path(d) / "a.pub")[0], priv.public_key)
            with self.assertRaises(ValueError):
                load_private_key(Path(d) / "b.key", "salah")
            self.assertNotIn(format(priv.d, "064x"), (Path(d) / "b.key").read_text())


if __name__ == "__main__":
    unittest.main()
