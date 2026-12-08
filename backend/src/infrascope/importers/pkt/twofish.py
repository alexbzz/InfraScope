"""Chiffrement par bloc Twofish (sens chiffrement uniquement), en Python pur.

Implémentation d'après la spécification de Schneier et al. (1998). Seul le
sens « chiffrement » est nécessaire : le mode EAX n'utilise que E_K (CTR + OMAC).
Validée par les vecteurs de test officiels (voir tests/test_twofish.py).
"""

from __future__ import annotations

_Q0_T = (
    (8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4),
    (14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13),
    (11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1),
    (13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10),
)
_Q1_T = (
    (2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5),
    (1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8),
    (4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15),
    (11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 8, 10),
)

_MDS = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01),
        (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
_RS = ((0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
       (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
       (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
       (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03))

_M32 = 0xFFFFFFFF


def _ror4(x: int, n: int) -> int:
    return ((x >> n) | (x << (4 - n))) & 0xF


def _build_q(t: tuple[tuple[int, ...], ...]) -> tuple[int, ...]:
    out = []
    for x in range(256):
        a0, b0 = x >> 4, x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ _ror4(b0, 1) ^ ((8 * a0) & 0xF)
        a2, b2 = t[0][a1], t[1][b1]
        a3 = a2 ^ b2
        b3 = a2 ^ _ror4(b2, 1) ^ ((8 * a2) & 0xF)
        a4, b4 = t[2][a3], t[3][b3]
        out.append((b4 << 4) | a4)
    return tuple(out)


Q0 = _build_q(_Q0_T)
Q1 = _build_q(_Q1_T)


def _gf_mul(a: int, b: int, poly: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= poly
        b >>= 1
    return r


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def _ror(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _M32


def _q_chain(i: int, v: int, lb: list[list[int]]) -> int:
    """Passage de l'octet v (colonne i) dans la chaîne de q-boxes de h."""
    k = len(lb)
    if k == 4:
        v = (Q1, Q0, Q0, Q1)[i][v] ^ lb[3][i]
    if k >= 3:
        v = (Q1, Q1, Q0, Q0)[i][v] ^ lb[2][i]
    a, b, c = ((Q0, Q0, Q1), (Q1, Q0, Q0), (Q0, Q1, Q1), (Q1, Q1, Q0))[i]
    return c[b[a[v] ^ lb[1][i]] ^ lb[0][i]]


def _mds_column(i: int, y: int) -> int:
    z = 0
    for r in range(4):
        z |= _gf_mul(_MDS[r][i], y, 0x169) << (8 * r)
    return z


def _key_bytes(key_words: list[int]) -> list[list[int]]:
    return [[(w >> (8 * i)) & 0xFF for i in range(4)] for w in key_words]


def _h(x: int, key_words: list[int]) -> int:
    """Fonction h de la spécification. key_words = (L0, L1, ..., Lk-1)."""
    lb = _key_bytes(key_words)
    z = 0
    for i in range(4):
        z ^= _mds_column(i, _q_chain(i, (x >> (8 * i)) & 0xFF, lb))
    return z


class Twofish:
    """Twofish, clé de 128, 192 ou 256 bits. Sens chiffrement uniquement."""

    block_size = 16

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("clé Twofish : 16, 24 ou 32 octets")
        k = len(key) // 8
        m = [int.from_bytes(key[4 * i:4 * i + 4], "little") for i in range(2 * k)]
        me, mo = m[0::2], m[1::2]
        s = []
        for i in range(k):
            chunk = key[8 * i:8 * i + 8]
            word = 0
            for r in range(4):
                v = 0
                for c in range(8):
                    v ^= _gf_mul(_RS[r][c], chunk[c], 0x14D)
                word |= v << (8 * r)
            s.append(word)
        self._s = list(reversed(s))  # S = (S_{k-1}, ..., S_0)
        rho = 0x01010101
        self._k = []
        for i in range(20):
            a = _h((2 * i * rho) & _M32, me)
            b = _rol(_h(((2 * i + 1) * rho) & _M32, mo), 8)
            self._k.append((a + b) & _M32)
            self._k.append(_rol((a + 2 * b) & _M32, 9))
        # g(X) = h(X, S) : chaque octet suit sa propre chaîne de q-boxes, puis la
        # MDS (linéaire) mélange -> 4 tables de 256 entrées, combinées par XOR.
        lb = _key_bytes(self._s)
        self._g_tables = [[_mds_column(i, _q_chain(i, v, lb)) for v in range(256)]
                          for i in range(4)]

    def _g(self, x: int) -> int:
        t = self._g_tables
        return (t[0][x & 0xFF] ^ t[1][(x >> 8) & 0xFF]
                ^ t[2][(x >> 16) & 0xFF] ^ t[3][x >> 24])

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("bloc de 16 octets attendu")
        kk = self._k
        r = [int.from_bytes(block[4 * i:4 * i + 4], "little") ^ kk[i] for i in range(4)]
        r0, r1, r2, r3 = r
        g = self._g
        for rnd in range(16):
            t0 = g(r0)
            t1 = g(_rol(r1, 8))
            f0 = (t0 + t1 + kk[2 * rnd + 8]) & _M32
            f1 = (t0 + 2 * t1 + kk[2 * rnd + 9]) & _M32
            r0, r1, r2, r3 = _ror(r2 ^ f0, 1), _rol(r3, 1) ^ f1, r0, r1
        out = (r2 ^ kk[4], r3 ^ kk[5], r0 ^ kk[6], r1 ^ kk[7])
        return b"".join(w.to_bytes(4, "little") for w in out)
