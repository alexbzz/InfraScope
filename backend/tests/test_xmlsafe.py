from infrascope.importers.pkt.xmlsafe import parse_pt_xml


def test_control_chars_and_refs_tolerated():
    xml = b"<R><LINE>banner motd \x03Hi\x03</LINE><L2>a&#x3;b&#3;c&#10;d</L2></R>\x00"
    p = parse_pt_xml(xml)
    assert p.root.findtext("LINE") == "banner motd �Hi�"
    assert p.root.findtext("L2") == "a�b�c\nd"
    assert p.replaced_chars == 5


def test_entity_expansion_blocked():
    import pytest
    from defusedxml import EntitiesForbidden
    bomb = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa">]><r>&a;</r>'
    with pytest.raises(EntitiesForbidden):
        parse_pt_xml(bomb)
