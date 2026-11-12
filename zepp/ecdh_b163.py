"""
ECDH on NIST B-163 (sect163r2) with Gadgetbridge's byte layout.

Port of nodomain.freeyourgadget.gadgetbridge.util.ECDH_B163 using Python big ints.
Layout (all little-endian):
  private key : 24 bytes (bits >= 162 are cleared before use)
  public key  : 48 bytes = X(24) || Y(24)
  shared      : 48 bytes = X(24) || Y(24) of  priv * remote_pub   (NOT hashed!)
"""
import os

DEGREE = 163
POLY = (1 << 163) | 0xC9                      # x^163 + x^7 + x^6 + x^3 + 1
B = 0x20A601907B8C953CA1481EB10512F78744A3205FD
GX = 0x3F0EBA16286A2D57EA0991168D4994637E8343E36
GY = 0x0D51FBC6C71A0094FA2CDD545B11C5C0C797324F1
ORDER = 0x40000000000000000000292FE77E70C12A4234C33


def _mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> DEGREE:
            a ^= POLY
    return r


def _inv(a: int) -> int:
    u, v, g1, g2 = a, POLY, 1, 0
    while u != 1:
        j = u.bit_length() - v.bit_length()
        if j < 0:
            u, v, g1, g2 = v, u, g2, g1
            j = -j
        u ^= v << j
        g1 ^= g2 << j
    return g1


Point = "tuple[int,int] | None"   # None = point at infinity


def on_curve(p) -> bool:
    if p is None:
        return False
    x, y = p
    x2 = _mul(x, x)
    return (_mul(y, y) ^ _mul(x, y)) == (_mul(x2, x) ^ x2 ^ B)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if y1 == y2 and x1 != 0:
            lam = x1 ^ _mul(y1, _inv(x1))
            x3 = _mul(lam, lam) ^ lam ^ 1          # a = 1
            y3 = _mul(x1, x1) ^ _mul(lam ^ 1, x3)
            return (x3, y3)
        return None
    lam = _mul(y1 ^ y2, _inv(x1 ^ x2))
    x3 = _mul(lam, lam) ^ lam ^ x1 ^ x2 ^ 1
    y3 = _mul(lam, x1 ^ x3) ^ x3 ^ y1
    return (x3, y3)


def _scalar_mul(k: int, p):
    r = None
    for i in range(k.bit_length() - 1, -1, -1):
        r = _add(r, r)
        if (k >> i) & 1:
            r = _add(r, p)
    return r


def _pt_to_bytes(p) -> bytes:
    return p[0].to_bytes(24, "little") + p[1].to_bytes(24, "little")


def _bytes_to_pt(b: bytes):
    return (int.from_bytes(b[:24], "little"), int.from_bytes(b[24:48], "little"))


def _clamp(priv: bytes) -> int:
    return int.from_bytes(priv, "little") & ((1 << 162) - 1)


def generate_private() -> bytes:
    while True:
        k = os.urandom(24)
        if int.from_bytes(k, "little").bit_length() >= DEGREE // 2:
            return k


def generate_public(priv: bytes) -> bytes:
    return _pt_to_bytes(_scalar_mul(_clamp(priv), (GX, GY)))


def generate_shared(priv: bytes, remote_pub: bytes) -> bytes:
    pt = _bytes_to_pt(remote_pub)
    if not on_curve(pt):
        raise ValueError("remote public key is not on the curve")
    res = _scalar_mul(_clamp(priv), pt)
    if res is None:
        raise ValueError("degenerate shared secret")
    return _pt_to_bytes(res)
