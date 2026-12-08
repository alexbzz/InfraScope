from datetime import datetime, timezone

from infrascope.analysis import analyze
from infrascope.model import (
    Confidence, DeviceType, NetworkEdge, NetworkInterface, NetworkNode, NetworkProject, Provenance,
)

P = Provenance(origin="manual")
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def itf(nid, name, *ips, confidence=Confidence.DECLARED):
    return NetworkInterface(id=f"{nid}:{name}", name=name, ip_addresses=list(ips), confidence=confidence)


def node(nid, t=DeviceType.ROUTER, ifaces=(), criticality=None, **props):
    return NetworkNode(id=nid, name=nid.upper(), device_type=t, source=P, confidence=Confidence.DECLARED,
                       interfaces=list(ifaces), criticality=criticality, properties=props)


def edge(eid, a, b, ai=None, bi=None):
    return NetworkEdge(id=eid, source_node_id=a, target_node_id=b, source_interface_id=ai,
                       target_interface_id=bi, source=P, confidence=Confidence.DECLARED)


def run(nodes, edges=()):
    return analyze(NetworkProject(id="p", name="lab", nodes=nodes, edges=list(edges)), now=NOW)


def by_rule(report, rule):
    return [f for f in report.findings if f.rule_id == rule]


CFG_OK = """hostname R1
enable secret 5 <masqué>
access-list 10 permit 192.168.1.0 0.0.0.255
line vty 0 4
 access-class 10 in
 transport input ssh
 login local
"""


def test_clean_config_has_no_ios_findings():
    r = run([node("r1", running_config=CFG_OK)])
    assert [f for f in r.findings if f.rule_id.startswith("IOS")] == []
    assert r.errors == []


def test_ios001_enable_password_with_line_evidence():
    r = run([node("r1", running_config="hostname R1\nenable password <masqué>\n")])
    [f] = by_rule(r, "IOS-001")
    assert f.kind == "suspicious_config" and f.severity == "medium"
    assert f.evidence[0].value == "ligne 2 : enable password <masqué>"
    assert f.evidence[0].source == P


def test_criticality_raises_severity():
    r = run([node("r1", criticality="critical", running_config="enable password <masqué>\n")])
    assert by_rule(r, "IOS-001")[0].severity == "high"


def test_ios002_telnet_explicit_vs_undeclared():
    r = run([node("r1", running_config="line vty 0 4\n transport input telnet ssh\n login\n"),
             node("r2", running_config="line vty 0 4\n login\n")])
    f1, = [f for f in by_rule(r, "IOS-002") if f.affected[0].id == "r1"]
    f2, = [f for f in by_rule(r, "IOS-002") if f.affected[0].id == "r2"]
    assert (f1.kind, f1.severity) == ("suspicious_config", "high")
    assert (f2.kind, f2.severity) == ("potential_risk", "low")
    assert "n'affirme pas" in f2.limitations


def test_ios003_access_class():
    r = run([node("r1", running_config="line vty 0 4\n transport input ssh\n"),
             node("r2", running_config="line vty 0 4\n transport input none\n")])
    assert [f.affected[0].id for f in by_rule(r, "IOS-003")] == ["r1"]


def test_ios004_snmp_rw_and_acl():
    r = run([node("r1", running_config="snmp-server community <masqué> RW\n"),
             node("r2", running_config="snmp-server community <masqué> RO 10\naccess-list 10 permit any\n")])
    sev = {f.affected[0].id: f.severity for f in by_rule(r, "IOS-004")}
    assert sev == {"r1": "high", "r2": "low"}


def test_ios005_permit_all_and_unused():
    cfg = ("access-list 101 permit ip any any\naccess-list 101 deny tcp any any eq 23\n"
           "ip access-list extended BLOCK\n deny ip any any\n"
           "interface Gi0/0\n ip access-group 101 in\n")
    fs = by_rule(run([node("r1", running_config=cfg)]), "IOS-005")
    titles = sorted(f.title for f in fs)
    assert titles == ["ACL « 101 » : tout est autorisé dès la première entrée",
                      "ACL « BLOCK » déclarée mais jamais utilisée"]


def fw(rules, **kw):
    return node("fw", DeviceType.FIREWALL, firewall_rules=rules, **kw)


def test_fw001_permissive_and_incomplete():
    r = run([fw([{"action": "allow", "source": "any", "destination": "any", "protocol": "any", "port": ""},
                 {"action": "allow", "source": "", "destination": "10.0.0.0/8", "protocol": "tcp", "port": "80"},
                 {"action": "allow", "source": "10.0.0.0/8", "destination": "any", "protocol": "tcp", "port": "443"}])])
    kinds = sorted((f.kind, f.severity) for f in by_rule(r, "FW-001"))
    assert kinds == [("missing_data", "info"), ("suspicious_config", "high")]


def test_fw002_shadowed_conflict_and_not_shadowed():
    r = run([fw([{"action": "allow", "source": "10.0.0.0/8", "destination": "any", "protocol": "tcp", "port": "1-1024"},
                 {"action": "deny", "source": "10.1.0.0/16", "destination": "192.168.1.10", "protocol": "tcp", "port": "22"},
                 {"action": "deny", "source": "10.1.0.0/16", "destination": "any", "protocol": "udp", "port": "53"},
                 {"action": "deny", "source": "any", "destination": "any", "protocol": "tcp", "port": "22"}])])
    fs = by_rule(r, "FW-002")
    assert len(fs) == 1 and "règle 2" in fs[0].description and fs[0].severity == "medium"


def test_fw002_ports_any_not_covered_by_range():
    r = run([fw([{"action": "deny", "source": "any", "destination": "any", "protocol": "tcp", "port": "1-1024"},
                 {"action": "allow", "source": "any", "destination": "10.0.0.1", "protocol": "tcp", "port": ""}])])
    assert by_rule(r, "FW-002") == []


def test_svc001_cleartext_sensitive():
    r = run([node("db", DeviceType.DATABASE, services=[{"port": 23, "protocol": "tcp"},
                                                       {"port": 443, "protocol": "tcp"}])])
    [f] = by_rule(r, "SVC-001")
    assert f.title == "Service en clair : Telnet" and f.severity == "critical" and f.kind == "potential_risk"


def test_topo001_duplicate_ip_and_subnet_mismatch():
    a = node("a", ifaces=[itf("a", "g0", "10.0.0.1/24")])
    b = node("b", ifaces=[itf("b", "g0", "10.0.0.1/24")])
    c = node("c", ifaces=[itf("c", "g0", "10.9.0.2/24")])
    r = run([a, b, c], [edge("e1", "a", "c", "a:g0", "c:g0")])
    titles = sorted(f.title for f in by_rule(r, "TOPO-001"))
    assert titles == ["Adresse IP en double : 10.0.0.1", "Interfaces reliées dans des sous-réseaux différents"]
    assert all(f.kind == "confirmed" for f in by_rule(r, "TOPO-001"))


def test_topo001_same_subnet_ok():
    a = node("a", ifaces=[itf("a", "g0", "10.0.0.1/24")])
    b = node("b", ifaces=[itf("b", "g0", "10.0.0.2/24")])
    assert by_rule(run([a, b], [edge("e1", "a", "b", "a:g0", "b:g0")]), "TOPO-001") == []


def _exposure_nodes(with_fw):
    nodes = [node("net", DeviceType.INTERNET), node("r", DeviceType.ROUTER),
             node("db", DeviceType.DATABASE, criticality="critical")]
    edges = [edge("e1", "net", "r"), edge("e2", "r", "db")]
    if with_fw:
        nodes.append(node("fw", DeviceType.FIREWALL))
        edges = [edge("e1", "net", "fw"), edge("e2", "fw", "r"), edge("e3", "r", "db")]
    return nodes, edges


def test_expo001_path_without_firewall():
    [f] = by_rule(run(*_exposure_nodes(False)), "EXPO-001")
    assert f.severity == "critical" and f.kind == "potential_risk"
    assert f.evidence[1].value == "NET → R → DB"
    assert "ACL" in f.limitations


def test_expo001_firewall_blocks_path():
    assert by_rule(run(*_exposure_nodes(True)), "EXPO-001") == []


def test_expo001_untrusted_zone_by_cidr():
    zone = node("z", DeviceType.ZONE, trust_level="untrusted", cidr="203.0.113.0/24")
    guest = node("g", DeviceType.WORKSTATION, ifaces=[itf("g", "e0", "203.0.113.5/24")])
    db = node("db", DeviceType.DATABASE)
    [f] = by_rule(run([zone, guest, db], [edge("e1", "g", "db")]), "EXPO-001")
    assert "zone non fiable" in f.description


def test_expo001_missing_data():
    [f] = by_rule(run([node("r")]), "EXPO-001")
    assert f.kind == "missing_data" and f.affected[0].kind == "project"


def test_data001_groups():
    r = run([node("fw", DeviceType.FIREWALL), node("x", DeviceType.OTHER),
             node("pc", DeviceType.WORKSTATION, ifaces=[itf("pc", "port0", confidence=Confidence.UNKNOWN)])],
            [edge("e1", "pc", "x")])
    titles = sorted(f.title for f in by_rule(r, "DATA-001"))
    assert titles == sorted(["Interface au nom inconnu (1)", "Lien sans interface précisée (1)",
                             "Équipement de type « Autre » (1)", "Équipement sans adresse IP (2)",
                             "Firewall sans règle déclarée (1)"])


def test_deterministic_and_sorted_and_read_only():
    nodes, edges = _exposure_nodes(False)
    nodes[1] = node("r", running_config="enable password <masqué>\nline vty 0 4\n transport input telnet\n")
    p = NetworkProject(id="p", name="lab", nodes=nodes, edges=edges)
    before = p.model_dump_json()
    r1, r2 = analyze(p, now=NOW), analyze(p, now=NOW)
    assert r1 == r2 and p.model_dump_json() == before
    order = ["critical", "high", "medium", "low", "info"]
    sev = [order.index(f.severity) for f in r1.findings]
    assert sev == sorted(sev)
    assert sum(r1.counts_by_severity.values()) == len(r1.findings)


def test_rule_crash_is_isolated(monkeypatch):
    from infrascope.analysis import engine
    from infrascope.analysis.rules.base import Rule

    def boom(ctx):
        raise RuntimeError("panne")
        yield
    monkeypatch.setattr(engine, "RULES", [Rule("X-1", "x", "confirmed", "x", boom), *engine.RULES])
    r = run([node("r1", running_config="enable password <masqué>\n")])
    assert r.errors[0].rule_id == "X-1" and by_rule(r, "IOS-001")


def test_api_analysis(tmp_path):
    from fastapi.testclient import TestClient
    from infrascope.main import create_app
    from infrascope.settings import Settings
    c = TestClient(create_app(Settings(db_path=tmp_path / "t.db", max_upload_bytes=1024 * 1024)))
    nodes, edges = _exposure_nodes(False)
    body = NetworkProject(id="p", name="lab", nodes=nodes, edges=edges).model_dump(mode="json")
    res = c.post("/api/analysis", json=body)
    assert res.status_code == 200
    data = res.json()
    assert any(f["rule_id"] == "EXPO-001" for f in data["findings"]) and "preuve" in data["disclaimer"]
    assert c.get("/api/projects").json() == []  # rien n'est enregistré
    assert len(c.get("/api/analysis/rules").json()) == 11


def test_ios002_undeclared_grouped_per_node():
    r = run([node("r1", running_config="line vty 0 4\n login\nline vty 5 15\n login\n")])
    [f] = by_rule(r, "IOS-002")
    assert len(f.evidence) == 2


def test_system_acl_not_reported_unused():
    cfg = "ip access-list extended sl_def_acl\n deny tcp any any eq telnet\n"
    assert by_rule(run([node("r1", running_config=cfg)]), "IOS-005") == []


def test_same_ip_on_one_node_not_duplicate():
    n = node("wlc", ifaces=[itf("wlc", "a", "192.168.1.1/28"), itf("wlc", "b", "192.168.1.1/28")])
    assert by_rule(run([n]), "TOPO-001") == []
