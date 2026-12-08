from fastapi.testclient import TestClient

from infrascope.main import create_app
from infrascope.model import Confidence, DeviceType, NetworkEdge, NetworkNode, NetworkProject, Provenance
from infrascope.settings import Settings

P = Provenance(origin="manual")
EVIL = '<script>alert("x")</script>'


def project():
    r1 = NetworkNode(id="r1", name=EVIL, device_type=DeviceType.ROUTER, source=P, confidence=Confidence.DECLARED,
                     properties={"running_config": "hostname R1\nenable password <masqué>\nbanner motd TRESSECRET\n"})
    net = NetworkNode(id="net", name="Internet", device_type=DeviceType.INTERNET, source=P, confidence=Confidence.DECLARED)
    db = NetworkNode(id="db", name="DB | prod *", device_type=DeviceType.DATABASE, source=P, confidence=Confidence.DECLARED,
                     criticality="critical", properties={"services": [{"port": 5432, "protocol": "tcp", "name": "PostgreSQL"}]})
    return NetworkProject(id="p1", name="Lab <b>rapport</b>", nodes=[r1, net, db], edges=[
        NetworkEdge(id="e1", source_node_id="net", target_node_id="r1", source=P, confidence=Confidence.DECLARED),
        NetworkEdge(id="e2", source_node_id="r1", target_node_id="db", source=P, confidence=Confidence.DECLARED)])


def client(tmp_path):
    c = TestClient(create_app(Settings(db_path=tmp_path / "t.db", max_upload_bytes=1024 * 1024)))
    assert c.post("/api/projects", json=project().model_dump(mode="json")).status_code == 201
    return c


def test_html_report_content_escaping_and_headers(tmp_path):
    res = client(tmp_path).get("/api/projects/p1/report")
    assert res.status_code == 200 and res.headers["content-type"].startswith("text/html")
    assert "script-src" not in res.headers["content-security-policy"]
    assert "default-src 'none'" in res.headers["content-security-policy"]
    assert res.headers["x-content-type-options"] == "nosniff"
    body = res.text
    assert "<script" not in body and "&lt;script&gt;" in body and "<b>rapport" not in body
    for section in ("1. Synthèse", "2. Inventaire", "3. Résultats de l'analyse",
                    "4. Scénarios d'attaque hypothétiques", "5. Méthode et limites"):
        assert section in body
    assert "Mot de passe stocké avec un chiffrement faible" in body
    assert "Actif sensible joignable sans firewall" in body
    assert "HYPOTHÉTIQUES" in body and "Internet → DB | prod *" in body
    assert "TRESSECRET" not in body  # la configuration n'est pas reproduite
    assert "attachment" not in res.headers.get("content-disposition", "")


def test_markdown_report_is_download_and_escaped(tmp_path):
    res = client(tmp_path).get("/api/projects/p1/report", params={"format": "markdown"})
    assert res.status_code == 200 and "attachment" in res.headers["content-disposition"]
    md = res.text
    assert md.startswith("# Rapport InfraScope : Lab &lt;b&gt;rapport&lt;/b&gt;")
    assert "DB \\| prod \\*" in md and "<script" not in md


def test_report_unknown_project(tmp_path):
    assert client(tmp_path).get("/api/projects/nope/report").status_code == 404


def test_report_of_imported_pkt_has_provenance_and_no_secret(tmp_path):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from make_pkt_fixture import XML
    from infrascope.importers.pkt.codec import encode_pkt_for_tests
    c = TestClient(create_app(Settings(db_path=tmp_path / "t.db", max_upload_bytes=1024 * 1024)))
    pre = c.post("/api/imports/pkt", files={"file": ("lab.pkt", encode_pkt_for_tests(XML.encode()))}).json()
    pid = c.post("/api/projects", json=pre["project"]).json()["id"]
    body = c.get(f"/api/projects/{pid}/report").text
    assert "lab.pkt" in body and "Version Packet Tracer" in body and "SECRETHASH" not in body
