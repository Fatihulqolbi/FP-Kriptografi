"""Pengujian ECDSA (termasuk test vector RFC 6979) dan HKDF."""

import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from secureshare import ecdsa
from secureshare.ecc import P256
from secureshare.ecdh import hkdf_sha256
from secureshare.keys import PrivateKey, PublicKey, generate_private_key


class TestRFC6979Vector(unittest.TestCase):
    """RFC 6979 Lampiran A.2.5: ECDSA P-256, SHA-256, pesan "sample"."""

    D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    K = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
    R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8

    def test_public_key(self):
        Q = PrivateKey(P256, self.D).public_key.Q
        self.assertEqual((Q.x, Q.y), (self.UX, self.UY))

    def test_nonce(self):
        k = ecdsa.rfc6979_nonce(self.D, hashlib.sha256(b"sample").digest(), P256)
        self.assertEqual(k, self.K)

    def test_signature(self):
        self.assertEqual(ecdsa.sign(PrivateKey(P256, self.D), b"sample"), (self.R, self.S))


class TestECDSA(unittest.TestCase):
    def setUp(self):
        self.priv = generate_private_key()
        self.pub = self.priv.public_key
        self.msg = b"Dokumen penting: kontrak kerja sama 2026"

    def test_sign_verify(self):
        sig = ecdsa.sign(self.priv, self.msg)
        self.assertTrue(ecdsa.verify(self.pub, self.msg, sig))

    def test_modified_message_rejected(self):
        sig = ecdsa.sign(self.priv, self.msg)
        self.assertFalse(ecdsa.verify(self.pub, self.msg + b".", sig))

    def test_wrong_key_rejected(self):
        sig = ecdsa.sign(self.priv, self.msg)
        self.assertFalse(ecdsa.verify(generate_private_key().public_key, self.msg, sig))

    def test_out_of_range_rejected(self):
        r, s = ecdsa.sign(self.priv, self.msg)
        self.assertFalse(ecdsa.verify(self.pub, self.msg, (0, s)))
        self.assertFalse(ecdsa.verify(self.pub, self.msg, (r, P256.n)))

    def test_deterministic_and_distinct_nonces(self):
        self.assertEqual(ecdsa.sign(self.priv, self.msg), ecdsa.sign(self.priv, self.msg))
        r1, _ = ecdsa.sign(self.priv, b"pesan A")
        r2, _ = ecdsa.sign(self.priv, b"pesan B")
        self.assertNotEqual(r1, r2)

    def test_our_signature_verified_by_library(self):
        r, s = ecdsa.sign(self.priv, self.msg)
        lib_pub = ec.derive_private_key(self.priv.d, ec.SECP256R1()).public_key()
        lib_pub.verify(encode_dss_signature(r, s), self.msg, ec.ECDSA(hashes.SHA256()))  # raise bila gagal

    def test_library_signature_verified_by_us(self):
        lib_priv = ec.derive_private_key(self.priv.d, ec.SECP256R1())
        r, s = decode_dss_signature(lib_priv.sign(self.msg, ec.ECDSA(hashes.SHA256())))
        self.assertTrue(ecdsa.verify(self.pub, self.msg, (r, s)))

    def test_library_rejects_tampered(self):
        r, s = ecdsa.sign(self.priv, self.msg)
        lib_pub = ec.derive_private_key(self.priv.d, ec.SECP256R1()).public_key()
        with self.assertRaises(InvalidSignature):
            lib_pub.verify(encode_dss_signature(r, s), self.msg + b"x", ec.ECDSA(hashes.SHA256()))


class TestHKDF(unittest.TestCase):
    def test_rfc5869_case1(self):
        ikm = bytes.fromhex("0b" * 22)
        salt = bytes.fromhex("000102030405060708090a0b0c")
        info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
        okm = hkdf_sha256(ikm, salt, info, 42)
        self.assertEqual(
            okm.hex(),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )

    def test_matches_library(self):
        ikm, salt, info = b"\x11" * 32, b"\x22" * 16, b"SecureShare-v1"
        lib = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)
        self.assertEqual(hkdf_sha256(ikm, salt, info, 32), lib)


if __name__ == "__main__":
    unittest.main()
