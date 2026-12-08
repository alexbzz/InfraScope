from infrascope.model import (
    Confidence, DeviceType, NetworkEdge, NetworkInterface, NetworkNode, NetworkProject, Provenance,
)
from infrascope.simulation.attack import AttackQuery, explore_attack_paths
from infrascope.simulation.paths import FlowQuery, simulate_flow

P = Provenance(origin="manual")


def itf(nid, name, ip=None, status="unknown"):
    return NetworkInterface(id=f"{nid}:{name}", name=name, ip_addresses=[ip] if ip else [], status=status)


def node(nid, t, ifaces=(), criticality=None, **props):
    return NetworkNode(id=nid, name=nid.upper(), device_type=t, source=P, confidence=Confidence.DECLARED,
                       interfaces=list(ifaces), criticality=criticality, properties=props)


def edge(eid, a, b, ai=None, bi=None):
    return NetworkEdge(id=eid, source_node_id=a, target_node_id=b, source_interface_id=ai,
                       target_interface_id=bi, source=P, confidence=Confidence.DECLARED)


R1_CFG = """hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
 ip access-group 110 in
interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.0
access-list 110 permit tcp 192.168.1.0 0.0.0.255 host 10.0.0.5 eq 80
line vty 0 4
 transport input ssh
"""


def lan(r1_cfg=R1_CFG, srv_services=({"port": 80, "protocol": "tcp", "name": "web"},), shutdown=False):
    pc = node("pc", DeviceType.WORKSTATION, [itf("pc", "Fa0", "192.168.1.10/24")])
    r1 = node("r1", DeviceType.ROUTER, [itf("r1", "GigabitEthernet0/0", "192.168.1.1/24"),
                                         itf("r1", "GigabitEthernet0/1", "10.0.0.1/24",
                                             status="admin_down" if shutdown else "up")],
              running_config=r1_cfg)
    srv = node("srv", DeviceType.SERVER, [itf("srv", "Fa0", "10.0.0.5/24")], services=list(srv_services))
    return NetworkProject(id="p", name="lab", nodes=[pc, r1, srv], edges=[
        edge("e1", "pc", "r1", "pc:Fa0", "r1:GigabitEthernet0/0"),
        edge("e2", "r1", "srv", "r1:GigabitEthernet0/1", "srv:Fa0")])


def q(port, proto="tcp", src="pc", dst="srv", **kw):
    return FlowQuery(source_node_id=src, target_node_id=dst, protocol=proto, port=port, **kw)


def test_flow_allowed_by_acl_entry():
    r = simulate_flow(lan(), q(80))
    assert r.verdict == "allowed" and r.simulation is True and "SIMULATION" in r.disclaimer
    [p] = r.paths
    assert [n.id for n in p.nodes] == ["pc", "r1", "srv"] and p.edge_ids == ["e1", "e2"]
    acl = next(d for d in p.decisions if d.control == "acl_in")
    assert acl.verdict == "allow" and "eq 80" in acl.rule and acl.evidence.value.startswith("ligne 7")
    assert p.source_address == "192.168.1.10" and p.target_address == "10.0.0.5"


def test_flow_blocked_by_implicit_deny():
    r = simulate_flow(lan(), q(22))
    assert r.verdict == "blocked" and r.paths[0].blocked_at.id == "r1"
    assert "refus implicite" in r.paths[0].decisions[0].rule


def test_source_ip_override():
    r = simulate_flow(lan(), q(80, source_ip="172.16.0.9"))
    assert r.verdict == "blocked" and r.paths[0].source_address == "172.16.0.9/32"


def test_undeclared_service_is_unknown():
    r = simulate_flow(lan(srv_services=()), q(80))
    assert r.verdict == "unknown"
    assert any(d.control == "service" and d.verdict == "unknown" for d in r.paths[0].decisions)


def test_shutdown_interface_blocks():
    r = simulate_flow(lan(shutdown=True), q(80))
    assert r.verdict == "blocked" and any(d.control == "interface" for d in r.paths[0].decisions)


def test_inbound_acl_also_filters_traffic_to_router():
    r = simulate_flow(lan(), q(22, src="pc", dst="r1"))
    assert r.verdict == "blocked" and r.paths[0].decisions[0].control == "acl_in"


def test_vty_target():
    p = lan(r1_cfg=R1_CFG.replace(" ip access-group 110 in\n", ""))
    assert simulate_flow(p, q(22, src="pc", dst="r1")).verdict == "allowed"
    r = simulate_flow(p, q(23, src="pc", dst="r1"))
    assert r.verdict == "blocked" and r.paths[0].decisions[-1].control == "vty"


def test_hosts_are_not_transit_and_no_path():
    pc = node("a", DeviceType.WORKSTATION)
    mid = node("m", DeviceType.SERVER)
    b = node("b", DeviceType.SERVER)
    p = NetworkProject(id="p", name="x", nodes=[pc, mid, b], edges=[edge("e1", "a", "m"), edge("e2", "m", "b")])
    assert simulate_flow(p, q(80, src="a", dst="b")).verdict == "no_path"


def _fw_project(rules):
    net = node("net", DeviceType.INTERNET)
    fw = node("fw", DeviceType.FIREWALL, firewall_rules=rules)
    db = node("db", DeviceType.DATABASE, [itf("db", "e0", "10.0.0.20/24")], criticality="critical",
              services=[{"port": 5432, "protocol": "tcp", "name": "PostgreSQL"}])
    return NetworkProject(id="p", name="x", nodes=[net, fw, db],
                          edges=[edge("e1", "net", "fw"), edge("e2", "fw", "db")])


def test_firewall_rules_and_default_deny():
    allow = _fw_project([{"action": "allow", "source": "any", "destination": "10.0.0.20", "protocol": "tcp", "port": "5432"}])
    r = simulate_flow(allow, q(5432, src="net", dst="db"))
    assert r.verdict == "allowed"
    assert any("adresse publique" in a for a in r.assumptions)
    deny = _fw_project([{"action": "allow", "source": "any", "destination": "10.0.0.20", "protocol": "tcp", "port": "443"}])
    r = simulate_flow(deny, q(5432, src="net", dst="db"))
    assert r.verdict == "blocked" and any("refus par défaut" in a for a in r.assumptions)
    r = simulate_flow(_fw_project([]), q(5432, src="net", dst="db"))
    assert r.verdict == "unknown"


def test_attack_paths_found_with_mitigation_and_deterministic():
    p = _fw_project([{"action": "allow", "source": "any", "destination": "any", "protocol": "any", "port": ""}])
    r1 = explore_attack_paths(p, AttackQuery())
    r2 = explore_attack_paths(p, AttackQuery())
    assert r1 == r2 and r1.status == "paths_found" and "HYPOTHÉTIQUES" in r1.disclaimer
    [ap] = r1.paths
    assert ap.entry.id == "net" and ap.target.id == "db" and len(ap.steps) == 1
    s = ap.steps[0]
    assert s.service.port == 5432 and s.flow_verdict == "allowed"
    assert "FW" in s.mitigation and "Hypothèse" in s.hypothesis


def test_attack_paths_multi_step_pivot():
    """Internet -> serveur web (DMZ) -> base, la base n'étant joignable que depuis le serveur web."""
    rules = [{"action": "allow", "source": "any", "destination": "10.1.0.10", "protocol": "tcp", "port": "443"},
             {"action": "allow", "source": "10.1.0.10", "destination": "10.0.0.20", "protocol": "tcp", "port": "5432"}]
    net = node("net", DeviceType.INTERNET)
    fw = node("fw", DeviceType.FIREWALL, firewall_rules=rules)
    web = node("web", DeviceType.SERVER, [itf("web", "e0", "10.1.0.10/24")],
               services=[{"port": 443, "protocol": "tcp", "name": "HTTPS"}])
    db = node("db", DeviceType.DATABASE, [itf("db", "e0", "10.0.0.20/24")],
              services=[{"port": 5432, "protocol": "tcp", "name": "PostgreSQL"}])
    p = NetworkProject(id="p", name="x", nodes=[net, fw, web, db],
                       edges=[edge("e1", "net", "fw"), edge("e2", "fw", "web"), edge("e3", "fw", "db")])
    r = explore_attack_paths(p, AttackQuery())
    assert [[s.target.id for s in ap.steps] for ap in r.paths] == [["web", "db"]]
    # Contre-test : sans la seconde règle, plus aucun scénario.
    p2 = p.model_copy(update={"nodes": [net, node("fw", DeviceType.FIREWALL, firewall_rules=rules[:1]), web, db]})
    assert explore_attack_paths(p2, AttackQuery()).status == "no_path"


def test_attack_paths_missing_data():
    r = explore_attack_paths(lan(), AttackQuery())
    assert r.status == "missing_data" and "point d'entrée" in r.message


def test_api_simulation(tmp_path):
    from fastapi.testclient import TestClient
    from infrascope.main import create_app
    from infrascope.settings import Settings
    c = TestClient(create_app(Settings(db_path=tmp_path / "t.db", max_upload_bytes=1024 * 1024)))
    body = {"project": lan().model_dump(mode="json"), "query": q(80).model_dump()}
    res = c.post("/api/simulation/flow", json=body)
    assert res.status_code == 200 and res.json()["verdict"] == "allowed"
    body["query"]["port"] = None
    assert c.post("/api/simulation/flow", json=body).status_code == 422
    res = c.post("/api/simulation/attack-paths", json={"project": lan().model_dump(mode="json")})
    assert res.status_code == 200 and res.json()["status"] == "missing_data"
    assert c.get("/api/projects").json() == []


def test_target_can_be_a_pivot_to_another_target():
    rules = [{"action": "allow", "source": "any", "destination": "10.1.0.10", "protocol": "tcp", "port": "443"},
             {"action": "allow", "source": "10.1.0.10", "destination": "10.0.0.20", "protocol": "tcp", "port": "5432"}]
    net = node("net", DeviceType.INTERNET)
    fw = node("fw", DeviceType.FIREWALL, firewall_rules=rules)
    web = node("web", DeviceType.SERVER, [itf("web", "e0", "10.1.0.10/24")], criticality="high",
               services=[{"port": 443, "protocol": "tcp", "name": "HTTPS"}])
    db = node("db", DeviceType.DATABASE, [itf("db", "e0", "10.0.0.20/24")],
              services=[{"port": 5432, "protocol": "tcp", "name": "PostgreSQL"}])
    p = NetworkProject(id="p", name="x", nodes=[net, fw, web, db],
                       edges=[edge("e1", "net", "fw"), edge("e2", "fw", "web"), edge("e3", "fw", "db")])
    r = explore_attack_paths(p, AttackQuery())
    assert sorted([s.target.id for s in ap.steps] for ap in r.paths) == [["web"], ["web", "db"]]
