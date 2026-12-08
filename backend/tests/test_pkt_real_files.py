"""Décodage de VRAIS fichiers Packet Tracer déposés dans tests/fixtures/pkt/.

Sans fichier, ces tests sont ignorés (skip) : la compatibilité n'est alors PAS prouvée.
"""
from pathlib import Path

import pytest

from infrascope.importers.pkt.codec import decode_pkt
from infrascope.importers.pkt.importer import PktImporter
from infrascope.importers.pkt.xmlsafe import parse_pt_xml

FIXTURES = sorted(p for p in (Path(__file__).parent / "fixtures" / "pkt").glob("*")
                  if p.suffix.lower() in {".pkt", ".pka"})


@pytest.mark.skipif(not FIXTURES, reason="aucun fichier .pkt réel dans tests/fixtures/pkt/")
@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.name)
def test_real_file_decodes_to_xml(path):
    original = path.read_bytes()
    decoded = decode_pkt(original)
    root = parse_pt_xml(decoded.xml).root
    assert root.findtext("VERSION"), "balise VERSION absente"
    PktImporter().parse(original, path.name)
    assert path.read_bytes() == original  # lecture seule
