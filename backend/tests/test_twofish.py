"""Vecteurs de test officiels Twofish (ecb_ival.txt / ecb_tbl.txt, Schneier et al.)."""
from infrascope.importers.pkt.twofish import Twofish

H = bytes.fromhex


def test_zero_key_128():
    assert Twofish(bytes(16)).encrypt_block(bytes(16)) == H("9F589F5CF6122C32B6BFEC2F2AE8C35A")


def test_zero_key_192():
    assert Twofish(bytes(24)).encrypt_block(bytes(16)) == H("EFA71F788965BD4453F860178FC19101")


def test_zero_key_256():
    assert Twofish(bytes(32)).encrypt_block(bytes(16)) == H("57FF739D4DC92C1BD7FC01700CC8216F")


def test_chained_128():
    # ecb_tbl.txt, KEYSIZE=128 : la clé et le clair de chaque ligne viennent des lignes précédentes.
    key, pt = bytes(16), bytes(16)
    expected = ["9F589F5CF6122C32B6BFEC2F2AE8C35A",
                "D491DB16E7B1C39E86CB086B789F5419",
                "019F9809DE1711858FAAC3A3BA20FBC3",
                "6363977DE839486297E661C6C9D668EB"]
    for exp in expected:
        ct = Twofish(key).encrypt_block(pt)
        assert ct == H(exp)
        key, pt = pt, ct
