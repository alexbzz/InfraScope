"""Décodage des fichiers Cisco Packet Tracer (.pkt / .pka) vers leur XML interne.

Algorithme repris de pka2xml (Mirco De Zorzi, licence BSD-2-Clause,
https://github.com/mircodz/pka2xml, include/pka2xml.hpp). Réécrit en Python ;
aucune ligne de code de pka2xml n'est copiée, seul l'algorithme est reproduit.

Format « récent » (Packet Tracer >= 5 d'après pka2xml), étapes de décodage :
  1. inversion + XOR :  p[i] = in[L-1-i] ^ ((L - i*L) & 0xFF)
  2. Twofish-EAX, clé = 16 x 0x89, nonce = 16 x 0x10, tag de 16 octets en fin
  3. XOR :              p[i] ^= (N - i) & 0xFF   (N = taille après étape 2)
  4. 4 octets big-endian = taille décompressée, puis flux zlib

Format « ancien » : étape 3 seule sur le fichier brut, puis étape 4.

Ce module ne fait que LIRE des octets : il n'écrit jamais dans le fichier source.
Les fonctions encode_* n'existent que pour les tests aller-retour.
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass, field
from typing import Literal

from .eax import Eax, EaxAuthenticationError
from .twofish import Twofish

PKT_KEY = bytes([137]) * 16
PKT_NONCE = bytes([16]) * 16

MAX_INPUT_BYTES = 50 * 1024 * 1024
MAX_XML_BYTES = 200 * 1024 * 1024

Scheme = Literal["twofish-eax", "legacy-xor-zlib"]


class PktDecodeError(ValueError):
    """Le fichier n'a pas pu être décodé comme un fichier Packet Tracer connu."""


@dataclass
class DecodedPkt:
    xml: bytes
    scheme: Scheme
    declared_size: int
    warnings: list[str] = field(default_factory=list)


def _xor_descending(data: bytes) -> bytes:
    n = len(data)
    return bytes(b ^ ((n - i) & 0xFF) for i, b in enumerate(data))


def _unscramble_outer(data: bytes) -> bytes:
    n = len(data)
    return bytes(data[n - 1 - i] ^ ((n - i * n) & 0xFF) for i in range(n))


def _scramble_outer(data: bytes) -> bytes:
    n = len(data)
    out = bytearray(n)
    for i in range(n):
        out[n - 1 - i] = data[i] ^ ((n - i * n) & 0xFF)
    return bytes(out)


def _inflate(data: bytes, max_xml: int) -> tuple[bytes, int, list[str]]:
    if len(data) < 6:
        raise PktDecodeError("contenu trop court pour un flux zlib")
    declared = int.from_bytes(data[:4], "big")
    if declared > max_xml:
        raise PktDecodeError(f"taille décompressée annoncée ({declared} o) au-delà de la limite")
    d = zlib.decompressobj()
    try:
        out = d.decompress(data[4:], max_xml + 1)
    except zlib.error as exc:
        raise PktDecodeError(f"flux zlib invalide : {exc}") from exc
    if len(out) > max_xml:
        raise PktDecodeError("contenu décompressé au-delà de la limite")
    warnings = []
    if not d.eof:
        warnings.append("flux zlib incomplet (fichier tronqué ?)")
    if len(out) != declared:
        warnings.append(f"taille annoncée {declared} o, taille réelle {len(out)} o")
    return out, declared, warnings


def _looks_legacy(data: bytes) -> bool:
    n = len(data)
    return n > 5 and (data[4] ^ ((n - 4) & 0xFF)) == 0x78


def decode_pkt(data: bytes, *, max_input: int = MAX_INPUT_BYTES,
               max_xml: int = MAX_XML_BYTES) -> DecodedPkt:
    if len(data) > max_input:
        raise PktDecodeError(f"fichier trop volumineux ({len(data)} o)")
    if len(data) < 32:
        raise PktDecodeError("fichier trop court")

    errors: list[str] = []
    if _looks_legacy(data):
        try:
            xml, declared, warnings = _inflate(_xor_descending(data), max_xml)
            return DecodedPkt(xml, "legacy-xor-zlib", declared, warnings)
        except PktDecodeError as exc:
            errors.append(f"ancien format : {exc}")

    try:
        plain = Eax(Twofish(PKT_KEY)).decrypt(PKT_NONCE, _unscramble_outer(data))
    except EaxAuthenticationError as exc:
        errors.append(f"format récent : {exc}")
        raise PktDecodeError("format non reconnu — " + " ; ".join(errors)) from exc
    xml, declared, warnings = _inflate(_xor_descending(plain), max_xml)
    return DecodedPkt(xml, "twofish-eax", declared, warnings)


# --- Encodage : uniquement pour les tests (fichiers synthétiques) ------------

def _deflate(xml: bytes) -> bytes:
    return len(xml).to_bytes(4, "big") + zlib.compress(xml)


def encode_pkt_for_tests(xml: bytes) -> bytes:
    plain = _xor_descending(_deflate(xml))
    return _scramble_outer(Eax(Twofish(PKT_KEY)).encrypt(PKT_NONCE, plain))


def encode_legacy_for_tests(xml: bytes) -> bytes:
    return _xor_descending(_deflate(xml))
