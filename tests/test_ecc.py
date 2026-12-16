"""Pengujian aritmetika kurva: contoh slide, sifat grup, dan kecocokan dengan library."""

import random
import unittest

from cryptography.hazmat.primitives.asymmetric import ec

from secureshare.ecc import (
    P256,
    TOY_E11,
    Point,
    decode_point,
    encode_point,
    scalar_mult,
    scalar_mult_double_and_add,
)
from secureshare.keys import PublicKey, generate_private_key


class TestToyCurveFromSlides(unittest.TestCase):
    """Contoh dari slide kuliah: y^2 = x^3 + x + 6 mod 11."""

    def test_point_count(self):
        pts = [(x, y) for x in range(11) for y in range(11) if TOY_E11.is_on_curve(x, y)]
        self.assertEqual(len(pts), 12)  # + O = 13 elemen
        self.assertIn((2, 4), pts)
        self.assertIn((10, 9), pts)

    def test_point_addition_slide(self):
        self.assertEqual(Point(TOY_E11, 2, 4) + Point(TOY_E11, 5, 9), Point(TOY_E11, 8, 8))

    def test_point_doubling_slide(self):
        self.assertEqual(Point(TOY_E11, 2, 4).double(), Point(TOY_E11, 5, 9))

    def test_inverse_and_identity(self):
        P = Point(TOY_E11, 3, 5)
        O = TOY_E11.infinity
        self.assertEqual(P + O, P)
        self.assertEqual(O + P, P)
        self.assertTrue((P + (-P)).is_infinity)

    def test_order_of_generator(self):
        G = TOY_E11.G
        self.assertTrue(scalar_mult_double_and_add(13, G).is_infinity)
        for k in range(1, 13):
            self.assertFalse(scalar_mult_double_and_add(k, G).is_infinity)

    def test_off_curve_rejected(self):
        with self.assertRaises(ValueError):
            Point(TOY_E11, 2, 5)


class TestGroupLaws(unittest.TestCase):
    def setUp(self):
        rnd = random.Random(1)
        self.ks = [rnd.randrange(1, P256.n) for _ in range(3)]
        self.P, self.Q, self.R = (scalar_mult(k, P256.G) for k in self.ks)

    def test_on_curve(self):
        for X in (self.P, self.Q, self.R):
            self.assertTrue(P256.is_on_curve(X.x, X.y))

    def test_commutative(self):
        self.assertEqual(self.P + self.Q, self.Q + self.P)

    def test_associative(self):
        self.assertEqual((self.P + self.Q) + self.R, self.P + (self.Q + self.R))

    def test_order_n(self):
        self.assertTrue(scalar_mult(P256.n, P256.G).is_infinity)
        self.assertEqual(scalar_mult(P256.n + 1, P256.G), P256.G)

    def test_distributive(self):
        a, b = self.ks[0], self.ks[1]
        self.assertEqual(scalar_mult(a + b, P256.G), scalar_mult(a, P256.G) + scalar_mult(b, P256.G))

    def test_ladder_equals_double_and_add(self):
        for k in self.ks:
            self.assertEqual(scalar_mult(k, P256.G), scalar_mult_double_and_add(k, P256.G))


class TestAgainstLibrary(unittest.TestCase):
    """Hasil implementasi sendiri harus identik dengan library `cryptography` (OpenSSL)."""

    def test_public_key_derivation(self):
        for _ in range(5):
            priv = generate_private_key()
            lib = ec.derive_private_key(priv.d, ec.SECP256R1())
            nums = lib.public_key().public_numbers()
            Q = priv.public_key.Q
            self.assertEqual((Q.x, Q.y), (nums.x, nums.y))

    def test_ecdh_matches_library(self):
        from secureshare.ecdh import ecdh_shared_secret

        a, b = generate_private_key(), generate_private_key()
        ours = ecdh_shared_secret(a, b.public_key)
        lib_a = ec.derive_private_key(a.d, ec.SECP256R1())
        lib_b = ec.derive_private_key(b.d, ec.SECP256R1())
        theirs = lib_a.exchange(ec.ECDH(), lib_b.public_key())
        self.assertEqual(ours, theirs)


class TestEncoding(unittest.TestCase):
    def test_roundtrip_uncompressed_and_compressed(self):
        Q = generate_private_key().public_key.Q
        for comp in (False, True):
            self.assertEqual(decode_point(P256, encode_point(Q, comp)), Q)

    def test_invalid_point_rejected(self):
        """Serangan invalid-curve: titik yang tidak berada pada kurva harus ditolak."""
        Q = generate_private_key().public_key.Q
        bad = b"\x04" + Q.x.to_bytes(32, "big") + ((Q.y + 1) % P256.p).to_bytes(32, "big")
        with self.assertRaises(ValueError):
            decode_point(P256, bad)
        with self.assertRaises(ValueError):
            PublicKey.from_bytes(P256, b"\x04" + b"\x00" * 64)

    def test_out_of_range_coordinate_rejected(self):
        """Koordinat >= p ditolak walaupun x mod p berada pada kurva (toy curve)."""
        with self.assertRaises(ValueError):
            Point(TOY_E11, 2 + 11, 4)
        with self.assertRaises(ValueError):
            decode_point(TOY_E11, bytes([4, 13, 4]))


if __name__ == "__main__":
    unittest.main()
