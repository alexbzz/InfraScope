import pytest
from pydantic import ValidationError

from infrascope.model import (
    Confidence, DeviceType, NetworkEdge, NetworkInterface, NetworkNode, NetworkProject, Provenance,
)

P = Provenance(origin="manual")


def node(nid, ifaces=()):
    return NetworkNode(id=nid, name=nid, device_type=DeviceType.ROUTER, source=P,
                       confidence=Confidence.DECLARED,
                       interfaces=[NetworkInterface(id=f"{nid}:{i}", name=i) for i in ifaces])


def edge(eid, a, b, ai=None, bi=None):
    return NetworkEdge(id=eid, source_node_id=a, target_node_id=b, source_interface_id=ai,
                       target_interface_id=bi, source=P, confidence=Confidence.DECLARED)


def test_valid_project_roundtrip_json():
    p = NetworkProject(name="lab", nodes=[node("r1", ["g0"]), node("r2", ["g0"])],
                       edges=[edge("e1", "r1", "r2", "r1:g0", "r2:g0")])
    assert NetworkProject.model_validate_json(p.model_dump_json()) == p


def test_duplicate_node_ids_rejected():
    with pytest.raises(ValidationError, match="en double"):
        NetworkProject(name="x", nodes=[node("a"), node("a")])


def test_orphan_edge_rejected():
    with pytest.raises(ValidationError, match="nœud inconnu"):
        NetworkProject(name="x", nodes=[node("a")], edges=[edge("e", "a", "b")])


def test_unknown_interface_rejected():
    with pytest.raises(ValidationError, match="interface inconnue"):
        NetworkProject(name="x", nodes=[node("a"), node("b")], edges=[edge("e", "a", "b", "a:zz")])


@pytest.mark.parametrize("field,value", [("vlan_id", 5000), ("vlan_id", 0),
                                         ("ip_addresses", ["300.1.1.1/24"]),
                                         ("mac_address", "zz:zz")])
def test_interface_validation(field, value):
    with pytest.raises(ValidationError):
        NetworkInterface(id="i", name="i", **{field: value})


def test_mac_normalized_from_cisco_format():
    assert NetworkInterface(id="i", name="i", mac_address="00D0.9799.3201").mac_address == "00:d0:97:99:32:01"


def test_unknown_fields_rejected():
    with pytest.raises(ValidationError):
        NetworkInterface(id="i", name="i", colour="red")
