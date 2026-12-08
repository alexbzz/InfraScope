"""Importeur .pkt sur des documents synthétiques reprenant la structure observée dans le corpus."""
import pytest

from infrascope.importers.base import UnsupportedFormatError
from infrascope.importers.pkt.codec import encode_legacy_for_tests, encode_pkt_for_tests
from infrascope.importers.pkt.importer import PktImporter
from infrascope.model import Confidence, DeviceType


def device(name, pt_type, model, x, y, ref=None, config=None, ports="", gateway=""):
    ref_xml = f"<SAVE_REF_ID>{ref}</SAVE_REF_ID>" if ref else ""
    cfg = ""
    if config is not None:
        cfg = "<RUNNINGCONFIG>" + "".join(f"<LINE>{l}</LINE>" for l in config) + "</RUNNINGCONFIG>"
    return (f"<DEVICE><ENGINE><TYPE model=\"{model}\" customModel=\"\">{pt_type}</TYPE>"
            f"<NAME translate=\"true\">{name}</NAME>{ref_xml}<GATEWAY>{gateway}</GATEWAY>"
            f"<MODULE><SLOT><MODULE>{ports}</MODULE></SLOT></MODULE>{cfg}</ENGINE>"
            f"<WORKSPACE><LOGICAL><X>{x}</X><Y>{y}</Y></LOGICAL><PHYSICAL/></WORKSPACE></DEVICE>")


def port(ptype, ip="", mask="", mac="0001.0203.0405"):
    return (f"<PORT><TYPE>{ptype}</TYPE><IP>{ip}</IP><SUBNET>{mask}</SUBNET>"
            f"<MACADDRESS>{mac}</MACADDRESS></PORT>")


def link(frm, to, p1, p2, ltype="eCopper"):
    return (f"<LINK><TYPE>{ltype}</TYPE><CABLE><LENGTH>1</LENGTH><FROM>{frm}</FROM>"
            f"<PORT>{p1}</PORT><TO>{to}</TO><PORT>{p2}</PORT><TYPE>eStraightThrough</TYPE></CABLE></LINK>")


def lab(devices, links, root="PACKETTRACER5", version="8.2.2.0400"):
    return (f"<{root}><VERSION>{version}</VERSION><NETWORK><DESCRIPTION>demo</DESCRIPTION>"
            f"<DEVICES>{''.join(devices)}</DEVICES><LINKS>{''.join(links)}</LINKS></NETWORK>"
            f"<OPTIONS><PASS>labpass</PASS></OPTIONS></{root}>")


R1_CONFIG = ["!", "hostname R1", "!", "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "!",
             "interface GigabitEthernet0/0", " ip address 192.168.1.1 255.255.255.0", "!",
             "interface GigabitEthernet0/1", " no ip address", " shutdown", "!",
             "line vty 0 4", " password 7 0822455D0A16", " login", "!",
             "ip route 0.0.0.0 0.0.0.0 203.0.113.1", "!", "banner motd \x03Privé\x03", "end"]


def basic_lab(**kw):
    devs = [
        device("R1", "Router", "2911", 100, 200, ref="save-ref-id:111", config=R1_CONFIG,
               ports=port("eCopperGigabitEthernet", "192.168.1.1", "255.255.255.0", "00D0.9799.3201")
               + port("eCopperGigabitEthernet")),
        device("PC1", "Pc", "PC-PT", 300.5, 200, ref="save-ref-id:222", gateway="192.168.1.1",
               ports=port("eCopperFastEthernet", "192.168.1.10", "255.255.255.0", "0005.5E84.BB4B")),
        device("Power Distribution Device0", "Power Distribution Device", "Power Distribution Device", 0, 0),
        device("Phone1", "IpPhone", "7960", 10, 10),
    ]
    links = [link("save-ref-id:111", "save-ref-id:222", "GigabitEthernet0/0", "FastEthernet0")]
    return lab(devs, links, **kw)


def run(xml: str, encoder=encode_pkt_for_tests, name="lab.pkt"):
    return PktImporter().parse(encoder(xml.encode()), name)


def codes(r):
    return [i.code for i in r.issues]


def test_basic_topology():
    r = run(basic_lab())
    p = r.project
    assert [n.name for n in p.nodes] == ["R1", "PC1", "Phone1"]
    r1, pc, phone = p.nodes
    assert r1.device_type is DeviceType.ROUTER and r1.model == "2911" and r1.vendor == "Cisco"
    assert (r1.position.x, r1.position.y) == (200, 400) and pc.position.x == 601  # × POSITION_SCALE
    assert p.metadata["import"]["position_scale"] == 2.0
    assert pc.device_type is DeviceType.WORKSTATION and phone.device_type is DeviceType.OTHER
    assert pc.properties["default_gateway"] == "192.168.1.1"
    assert p.metadata["import"]["pt_version"] == "8.2.2.0400"
    (e,) = p.edges
    assert (e.source_node_id, e.target_node_id) == (r1.id, pc.id)
    assert (e.source_interface_id, e.target_interface_id) == (f"{r1.id}:GigabitEthernet0/0",
                                                              f"{pc.id}:FastEthernet0")
    assert e.connection_type == "ethernet"
    assert r.stats["devices"] == 3 and r.stats["links"] == 1


def test_interfaces_from_config_and_ports():
    r1, pc, _ = run(basic_lab()).project.nodes
    by = {i.name: i for i in r1.interfaces}
    g0 = by["GigabitEthernet0/0"]
    assert [str(a) for a in g0.ip_addresses] == ["192.168.1.1/24"]
    assert g0.mac_address == "00:d0:97:99:32:01" and g0.confidence is Confidence.EXTRACTED
    assert by["GigabitEthernet0/1"].status == "admin_down"
    assert r1.properties["static_routes"] == [{"network": "0.0.0.0/0", "next_hop": "203.0.113.1"}]
    (fa0,) = pc.interfaces
    assert fa0.name == "FastEthernet0" and str(fa0.ip_addresses[0]) == "192.168.1.10/24"
    assert fa0.confidence is Confidence.INFERRED


def test_secrets_never_exported():
    r = run(basic_lab())
    js = r.project.model_dump_json()
    for secret in ("$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "0822455D0A16", "labpass"):
        assert secret not in js
    assert r.stats["masked_secrets"] == 2
    assert "pkt.config.secrets_masked" in codes(r)
    assert "pkt.xml.sanitized" in codes(r)  # délimiteurs de bannière 0x03


def test_unlinked_physical_object_skipped():
    r = run(basic_lab())
    assert "pkt.device.physical_only_skipped" in codes(r)
    assert r.stats["skipped_devices"] == 1


def test_index_based_endpoints_legacy_container():
    devs = [device("S1", "Switch", "2960-24TT", 0, 0, config=["interface FastEthernet0/1", "!"]),
            device("S2", "Switch", "2960-24TT", 50, 0, config=[])]
    xml = lab(devs, [link("0", "1", "FastEthernet0/1", "FastEthernet0/2")], version="5.2.0.0068")
    r = run(xml, encoder=encode_legacy_for_tests)
    assert r.project.metadata["import"]["container"] == "legacy-xor-zlib"
    (e,) = r.project.edges
    assert (e.source_node_id, e.target_node_id) == ("dev-0", "dev-1")


def test_unresolved_endpoint_is_not_invented():
    devs = [device("A", "Router", "2911", 0, 0, ref="save-ref-id:1", config=[]),
            device("B", "Router", "2911", 1, 1, ref="save-ref-id:2", config=[])]
    r = run(lab(devs, [link("save-ref-id:1", "save-ref-id:999", "G0/0", "G0/0")]))
    assert r.project.edges == []
    assert "pkt.link.unresolved_endpoint" in codes(r)


def test_unknown_port_name_flagged():
    devs = [device("SRV", "Server", "Server-PT", 0, 0,
                   ports=port("eCopperFastEthernet", "10.0.0.5", "255.255.255.0")
                   + port("eCopperFastEthernet", "10.0.1.5", "255.255.255.0"))]
    r = run(lab(devs, []))
    names = [i.name for i in r.project.nodes[0].interfaces]
    assert all("nom inconnu" in n for n in names) and len(names) == 2
    assert all(i.confidence is Confidence.UNKNOWN for i in r.project.nodes[0].interfaces)
    assert codes(r).count("pkt.interface.name_unknown") == 2


def test_wireless_port_flagged():
    devs = [device("LAP", "Laptop", "Laptop-PT", 0, 0,
                   ports=port("eHostWirelessN", "169.254.1.1", "255.255.0.0"))]
    assert "pkt.interface.wireless_unlinked" in codes(run(lab(devs, [])))


def test_pka_extension_refused_before_decoding(monkeypatch):
    from infrascope.importers.pkt import importer as mod

    def no_decode(_data):
        raise AssertionError("un .pka ne doit pas être déchiffré")
    monkeypatch.setattr(mod, "decode_pkt", no_decode)
    with pytest.raises(UnsupportedFormatError, match=r"\.pka"):
        PktImporter().parse(b"x" * 64, "Activite.PKA")


def test_activity_content_refused_even_if_renamed():
    working = lab([device("R1", "Router", "2911", 0, 0, config=[])], [])
    xml = (f"<PACKETTRACER5_ACTIVITY><VERSION>9.0.0.0810</VERSION>{working}{working}"
           f"<ACTIVITY PASS=\"secretpass\"/></PACKETTRACER5_ACTIVITY>")
    with pytest.raises(UnsupportedFormatError, match="activité"):
        run(xml, name="renomme.pkt")


def test_garbage_is_unsupported():
    import os
    with pytest.raises(UnsupportedFormatError):
        PktImporter().parse(os.urandom(2048), "x.pkt")


def test_non_pt_root_is_unsupported():
    with pytest.raises(UnsupportedFormatError, match="racine"):
        run("<SOMETHING><VERSION>1</VERSION></SOMETHING>")
