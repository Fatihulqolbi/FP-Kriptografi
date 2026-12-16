"""
Implementasi aritmetika kurva eliptik di atas medan prima GF(p).

Kurva berbentuk Weierstrass pendek:  y^2 = x^3 + a*x + b  (mod p)
dengan syarat 4a^3 + 27b^2 != 0 (mod p).

Semua operasi (penjumlahan titik, penggandaan titik, perkalian skalar)
ditulis sendiri mengikuti rumus pada materi kuliah ECC, TANPA library
kriptografi. Library `cryptography` hanya dipakai di unit test untuk
memastikan hasil implementasi ini identik dengan implementasi standar.
"""

from __future__ import annotations

from dataclasses import dataclass


# ---------------------------------------------------------------------------
# Definisi kurva
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Curve:
    name: str
    p: int   # bilangan prima modulus medan GF(p)
    a: int
    b: int
    gx: int  # koordinat titik basis G (di slide disebut B)
    gy: int
    n: int   # orde titik basis G (n*G = O)
    h: int = 1  # kofaktor = #E(GF(p)) / n

    def __post_init__(self):
        if (4 * self.a ** 3 + 27 * self.b ** 2) % self.p == 0:
            raise ValueError("Kurva singular: 4a^3 + 27b^2 = 0 (mod p)")

    @property
    def G(self) -> "Point":
        return Point(self, self.gx, self.gy)

    @property
    def infinity(self) -> "Point":
        return Point.infinity(self)

    @property
    def byte_len(self) -> int:
        return (self.p.bit_length() + 7) // 8

    def is_on_curve(self, x: int, y: int) -> bool:
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def rhs(self, x: int) -> int:
        """Ruas kanan persamaan kurva: x^3 + ax + b mod p."""
        return (x * x * x + self.a * x + self.b) % self.p


# ---------------------------------------------------------------------------
# Titik pada kurva
# ---------------------------------------------------------------------------
class Point:
    """Titik (x, y) pada kurva. Titik di tak hingga O direpresentasikan x=y=None."""

    __slots__ = ("curve", "x", "y")

    def __init__(self, curve: Curve, x: int | None, y: int | None, check: bool = True):
        self.curve = curve
        self.x = x
        self.y = y
        if check and x is not None:
            if not (0 <= x < curve.p and 0 <= y < curve.p) or not curve.is_on_curve(x, y):
                raise ValueError("Titik tidak berada pada kurva " + curve.name)

    @classmethod
    def infinity(cls, curve: Curve) -> "Point":
        return cls(curve, None, None, check=False)

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    # --- operator --------------------------------------------------------
    def __eq__(self, other) -> bool:
        return (
            isinstance(other, Point)
            and self.curve == other.curve
            and self.x == other.x
            and self.y == other.y
        )

    def __hash__(self):
        return hash((self.curve.name, self.x, self.y))

    def __repr__(self) -> str:
        if self.is_infinity:
            return "Point(O)"
        return f"Point({self.x}, {self.y})"

    def __neg__(self) -> "Point":
        if self.is_infinity:
            return self
        return Point(self.curve, self.x, (-self.y) % self.curve.p, check=False)

    def __add__(self, other: "Point") -> "Point":
        return point_add(self, other)

    def __sub__(self, other: "Point") -> "Point":
        return point_add(self, -other)

    def __rmul__(self, k: int) -> "Point":
        return scalar_mult(k, self)

    def double(self) -> "Point":
        return point_double(self)


# ---------------------------------------------------------------------------
# Operasi dasar grup
# ---------------------------------------------------------------------------
def inverse_mod(a: int, p: int) -> int:
    """Invers modulo p (a^-1 mod p) menggunakan algoritma Euclid diperluas
    (pow(a, -1, p) di Python >= 3.8 memakai algoritma yang sama)."""
    if a % p == 0:
        raise ZeroDivisionError("Tidak ada invers untuk 0 mod p")
    return pow(a, -1, p)


def point_add(P: Point, Q: Point) -> Point:
    """P + Q = R.

    m  = (yq - yp) / (xq - xp)  mod p
    xr = m^2 - xp - xq          mod p
    yr = m(xp - xr) - yp        mod p
    """
    if P.is_infinity:
        return Q
    if Q.is_infinity:
        return P
    c = P.curve
    p = c.p
    if P.x == Q.x:
        if (P.y + Q.y) % p == 0:
            # P + (-P) = O  (garis vertikal)
            return Point.infinity(c)
        return point_double(P)
    m = (Q.y - P.y) * inverse_mod(Q.x - P.x, p) % p
    xr = (m * m - P.x - Q.x) % p
    yr = (m * (P.x - xr) - P.y) % p
    return Point(c, xr, yr, check=False)


def point_double(P: Point) -> Point:
    """2P = R.

    m  = (3xp^2 + a) / (2yp)  mod p
    xr = m^2 - 2xp            mod p
    yr = m(xp - xr) - yp      mod p
    Jika yp = 0 maka garis singgung vertikal sehingga 2P = O.
    """
    if P.is_infinity or P.y == 0:
        return Point.infinity(P.curve)
    c = P.curve
    p = c.p
    m = (3 * P.x * P.x + c.a) * inverse_mod(2 * P.y, p) % p
    xr = (m * m - 2 * P.x) % p
    yr = (m * (P.x - xr) - P.y) % p
    return Point(c, xr, yr, check=False)


# ---------------------------------------------------------------------------
# Perkalian skalar kP
# ---------------------------------------------------------------------------
def scalar_mult_double_and_add(k: int, P: Point) -> Point:
    """Perkalian titik metode double-and-add (kiri ke kanan), persis seperti
    di slide: 23P = 2(2(2(2P) + P) + P) + P.

    Catatan keamanan: jumlah operasi penjumlahan bergantung pada jumlah bit '1'
    di k, sehingga rentan serangan timing / power analysis. Fungsi ini hanya
    dipakai untuk penjelasan dan perbandingan.
    """
    k %= P.curve.n
    R = Point.infinity(P.curve)
    for bit in bin(k)[2:]:
        R = point_double(R)
        if bit == "1":
            R = point_add(R, P)
    return R


def scalar_mult(k: int, P: Point) -> Point:
    """Perkalian titik metode Montgomery ladder.

    Setiap bit skalar selalu memicu tepat satu penjumlahan dan satu
    penggandaan, sehingga pola operasinya seragam (lebih tahan terhadap
    serangan timing sederhana dibanding double-and-add biasa).
    Invarian: R1 - R0 = P.
    """
    if P.is_infinity:
        return P
    return _ladder(k % P.curve.n, P)


def _ladder(k: int, P: Point) -> Point:
    """Inti Montgomery ladder tanpa reduksi k mod n."""
    if k == 0 or P.is_infinity:
        return Point.infinity(P.curve)
    R0 = Point.infinity(P.curve)
    R1 = P
    for bit in bin(k)[2:]:
        if bit == "1":
            R0 = point_add(R0, R1)
            R1 = point_double(R1)
        else:
            R1 = point_add(R0, R1)
            R0 = point_double(R0)
    return R0


# ---------------------------------------------------------------------------
# Kurva yang dipakai
# ---------------------------------------------------------------------------
# NIST P-256 / secp256r1 (FIPS 186-4, SEC 2). Tingkat keamanan ~128 bit.
P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,  # = -3 mod p
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)

# Kurva contoh dari slide kuliah: y^2 = x^3 + x + 6 mod 11.
# Memiliki 12 titik + O = 13 elemen (13 prima, jadi setiap titik != O
# membangkitkan seluruh grup). Hanya untuk ilustrasi / pengujian.
TOY_E11 = Curve(name="E11-toy", p=11, a=1, b=6, gx=2, gy=7, n=13, h=1)

CURVES = {c.name: c for c in (P256, TOY_E11)}


def get_curve(name: str) -> Curve:
    try:
        return CURVES[name]
    except KeyError:
        raise ValueError(f"Kurva tidak dikenal: {name}") from None


# ---------------------------------------------------------------------------
# Encoding titik (SEC 1 v2, bagian 2.3.3 / 2.3.4)
# ---------------------------------------------------------------------------
def encode_point(P: Point, compressed: bool = False) -> bytes:
    if P.is_infinity:
        raise ValueError("Titik O tidak boleh di-encode sebagai kunci publik")
    L = P.curve.byte_len
    x = P.x.to_bytes(L, "big")
    if compressed:
        return bytes([2 + (P.y & 1)]) + x
    return b"\x04" + x + P.y.to_bytes(L, "big")


def _sqrt_mod(a: int, p: int) -> int:
    if p % 4 != 3:
        raise NotImplementedError("Akar modulo hanya diimplementasikan untuk p = 3 mod 4")
    r = pow(a, (p + 1) // 4, p)
    if r * r % p != a % p:
        raise ValueError("Bukan residu kuadratik: x tidak berada pada kurva")
    return r


def decode_point(curve: Curve, data: bytes) -> Point:
    """Decode kunci publik dan VALIDASI penuh: format, rentang koordinat,
    titik berada pada kurva, dan bukan titik O. Validasi ini mencegah
    serangan invalid-curve / small-subgroup pada ECDH."""
    L = curve.byte_len
    if len(data) == 1 + 2 * L and data[0] == 4:
        x = int.from_bytes(data[1 : 1 + L], "big")
        y = int.from_bytes(data[1 + L :], "big")
    elif len(data) == 1 + L and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= curve.p:
            raise ValueError("Koordinat x di luar rentang")
        y = _sqrt_mod(curve.rhs(x), curve.p)
        if (y & 1) != (data[0] & 1):
            y = curve.p - y
    else:
        raise ValueError("Format titik tidak valid")
    P = Point(curve, x, y)  # konstruktor memeriksa titik berada pada kurva
    # Kofaktor h = 1 untuk P-256, jadi titik valid pasti berada di subgrup orde n.
    if curve.h != 1 and not _ladder(curve.n, P).is_infinity:
        raise ValueError("Titik tidak berada pada subgrup orde n")
    return P
