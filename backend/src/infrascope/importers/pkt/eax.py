"""Mode EAX (Bellare, Rogaway, Wagner 2004) générique sur un chiffrement de 128 bits.

Le chiffrement par bloc est injecté (Twofish en production, AES dans les tests
pour comparer avec une implémentation de référence).
"""

from __future__ import annotations

import hmac
from typing import Protocol


class BlockCipher(Protocol):
    def encrypt_block(self, block: bytes) -> bytes: ...


class EaxAuthenticationError(ValueError):
    """Le tag EAX ne correspond pas : données corrompues ou mauvaise clé."""


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _dbl(block: bytes) -> bytes:
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n ^ 0x87) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


class Eax:
    def __init__(self, cipher: BlockCipher, tag_size: int = 16) -> None:
        if not 1 <= tag_size <= 16:
            raise ValueError("taille de tag invalide")
        self._c = cipher
        self._tag_size = tag_size
        l_ = cipher.encrypt_block(bytes(16))
        self._k1 = _dbl(l_)
        self._k2 = _dbl(self._k1)

    def _omac(self, t: int, data: bytes) -> bytes:
        msg = bytes(15) + bytes([t]) + data  # jamais vide
        n_blocks = (len(msg) + 15) // 16
        last = msg[16 * (n_blocks - 1):]
        if len(last) == 16:
            last = _xor(last, self._k1)
        else:
            last = _xor(last + b"\x80" + bytes(15 - len(last)), self._k2)
        state = bytes(16)
        enc = self._c.encrypt_block
        for i in range(n_blocks - 1):
            state = enc(_xor(state, msg[16 * i:16 * i + 16]))
        return enc(_xor(state, last))

    def _ctr(self, nonce_mac: bytes, data: bytes) -> bytes:
        ctr = int.from_bytes(nonce_mac, "big")
        enc = self._c.encrypt_block
        out = bytearray(len(data))
        mask = (1 << 128) - 1
        for off in range(0, len(data), 16):
            ks = enc(ctr.to_bytes(16, "big"))
            chunk = data[off:off + 16]
            out[off:off + len(chunk)] = _xor(chunk, ks)
            ctr = (ctr + 1) & mask
        return bytes(out)

    def encrypt(self, nonce: bytes, plaintext: bytes, header: bytes = b"") -> bytes:
        """Retourne ciphertext || tag."""
        n = self._omac(0, nonce)
        h = self._omac(1, header)
        c = self._ctr(n, plaintext)
        tag = _xor(_xor(n, self._omac(2, c)), h)[: self._tag_size]
        return c + tag

    def decrypt(self, nonce: bytes, data: bytes, header: bytes = b"") -> bytes:
        """data = ciphertext || tag. Lève EaxAuthenticationError si le tag est faux."""
        if len(data) < self._tag_size:
            raise EaxAuthenticationError("données plus courtes que le tag")
        c, tag = data[: -self._tag_size], data[-self._tag_size:]
        n = self._omac(0, nonce)
        h = self._omac(1, header)
        expected = _xor(_xor(n, self._omac(2, c)), h)[: self._tag_size]
        if not hmac.compare_digest(expected, tag):
            raise EaxAuthenticationError("tag EAX invalide")
        return self._ctr(n, c)
