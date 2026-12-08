"""Tests aller-retour sur des fichiers SYNTHÉTIQUES.

Ils prouvent la cohérence interne du codec, PAS la compatibilité avec de vrais
fichiers Packet Tracer : celle-ci est testée par test_pkt_real_files.py.
"""
import pytest

from infrascope.importers.pkt.codec import (
    PktDecodeError, decode_pkt, encode_legacy_for_tests, encode_pkt_for_tests,
)

XML = b"<PACKETTRACER5><VERSION>0.0.0.0000</VERSION><NETWORK/></PACKETTRACER5>" * 20


def test_roundtrip_recent():
    d = decode_pkt(encode_pkt_for_tests(XML))
    assert d.scheme == "twofish-eax" and d.xml == XML and not d.warnings


def test_roundtrip_legacy():
    d = decode_pkt(encode_legacy_for_tests(XML))
    assert d.scheme == "legacy-xor-zlib" and d.xml == XML


def test_corrupted_file_rejected():
    blob = bytearray(encode_pkt_for_tests(XML))
    blob[len(blob) // 2] ^= 0xFF
    with pytest.raises(PktDecodeError):
        decode_pkt(bytes(blob))


def test_random_bytes_rejected():
    import os
    with pytest.raises(PktDecodeError):
        decode_pkt(os.urandom(4096))


def test_size_limits():
    with pytest.raises(PktDecodeError):
        decode_pkt(b"x" * 100, max_input=50)
    with pytest.raises(PktDecodeError):  # bombe zlib : limite de décompression
        decode_pkt(encode_pkt_for_tests(b"A" * 1_000_000), max_xml=10_000)
