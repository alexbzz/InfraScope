import json

import pytest
from fastapi.testclient import TestClient

from infrascope.importers.pkt.codec import encode_pkt_for_tests
from infrascope.main import create_app
from infrascope.settings import Settings

PROJECT = {
    "name": "Lab",
    "nodes": [
        {"id": "r1", "name": "R1", "device_type": "router", "source": {"origin": "manual"},
         "confidence": "declared", "position": {"x": 10, "y": 20},
         "interfaces": [{"id": "r1:g0", "name": "G0/0", "ip_addresses": ["10.0.0.1/24"]}]},
        {"id": "pc1", "name": "PC1", "device_type": "workstation",
         "source": {"origin": "manual"}, "confidence": "declared"},
    ],
    "edges": [{"id": "e1", "source_node_id": "r1", "source_interface_id": "r1:g0",
               "target_node_id": "pc1", "source": {"origin": "manual"}, "confidence": "declared"}],
}

PKT_XML = (b"<PACKETTRACER5><VERSION>8.2.2.0400</VERSION><NETWORK><DESCRIPTION/><DEVICES>"
           b"<DEVICE><ENGINE><TYPE model=\"2911\">Router</TYPE><NAME>R1</NAME></ENGINE>"
           b"<WORKSPACE><LOGICAL><X>1</X><Y>2</Y></LOGICAL></WORKSPACE></DEVICE>"
           b"</DEVICES><LINKS/></NETWORK></PACKETTRACER5>")


@pytest.fixture
def client(tmp_path):
    app = create_app(Settings(db_path=tmp_path / "t.db", max_upload_bytes=1024 * 1024))
    with TestClient(app) as c:
        yield c


def test_health(client):
    assert client.get("/api/health").json()["status"] == "ok"


def test_crud(client):
    created = client.post("/api/projects", json=PROJECT)
    assert created.status_code == 201
    pid = created.json()["id"]
    assert [p["node_count"] for p in client.get("/api/projects").json()] == [2]
    got = client.get(f"/api/projects/{pid}").json()
    assert got["nodes"][0]["interfaces"][0]["ip_addresses"] == ["10.0.0.1/24"]
    got["name"] = "Lab modifié"
    upd = client.put(f"/api/projects/{pid}", json=got)
    assert upd.status_code == 200 and upd.json()["created_at"] == created.json()["created_at"]
    assert client.get(f"/api/projects/{pid}").json()["name"] == "Lab modifié"
    assert client.post("/api/projects", json=got).status_code == 409
    assert client.delete(f"/api/projects/{pid}").status_code == 204
    assert client.get(f"/api/projects/{pid}").status_code == 404
    assert client.delete(f"/api/projects/{pid}").status_code == 404


def test_invalid_project_rejected(client):
    bad = json.loads(json.dumps(PROJECT))
    bad["edges"][0]["target_node_id"] = "nope"
    assert client.post("/api/projects", json=bad).status_code == 422


def test_put_id_mismatch(client):
    pid = client.post("/api/projects", json=PROJECT).json()["id"]
    body = client.get(f"/api/projects/{pid}").json() | {"id": "other"}
    assert client.put(f"/api/projects/{pid}", json=body).status_code == 422


def test_export_import_roundtrip(client):
    pid = client.post("/api/projects", json=PROJECT).json()["id"]
    exported = client.get(f"/api/projects/{pid}/export")
    assert "attachment" in exported.headers["content-disposition"]
    original = client.get(f"/api/projects/{pid}").json()
    client.delete(f"/api/projects/{pid}")
    files = {"file": ("lab.infrascope.json", exported.content, "application/json")}
    imported = client.post("/api/projects/import", files=files)
    assert imported.status_code == 201
    a, b = imported.json(), original
    for k in ("created_at", "updated_at"):
        a.pop(k), b.pop(k)
    assert a == b
    assert client.post("/api/projects/import", files=files).status_code == 409
    copy = client.post("/api/projects/import?as_copy=true", files=files)
    assert copy.status_code == 201 and copy.json()["id"] != pid


def test_import_rejects_garbage(client):
    files = {"file": ("x.json", b"{not json", "application/json")}
    assert client.post("/api/projects/import", files=files).status_code == 422


def test_upload_size_limit(client):
    files = {"file": ("big.pkt", b"x" * (1024 * 1024 + 1), "application/octet-stream")}
    assert client.post("/api/imports/pkt", files=files).status_code == 413


def test_pkt_preview_not_saved(client):
    files = {"file": ("../../etc/lab.pkt", encode_pkt_for_tests(PKT_XML), "application/octet-stream")}
    r = client.post("/api/imports/pkt", files=files)
    assert r.status_code == 200
    body = r.json()
    assert body["project"]["nodes"][0]["name"] == "R1"
    assert body["project"]["metadata"]["import"]["file_name"] == "lab.pkt"
    assert client.get("/api/projects").json() == []


def test_pkt_unsupported(client):
    files = {"file": ("x.pkt", b"\x00" * 4096, "application/octet-stream")}
    r = client.post("/api/imports/pkt", files=files)
    assert r.status_code == 422 and "non pris en charge" in r.json()["detail"]


def test_unknown_importer(client):
    files = {"file": ("x.csv", b"a,b", "text/csv")}
    assert client.post("/api/imports/csv", files=files).status_code == 404
    assert [i["format_id"] for i in client.get("/api/imports").json()] == ["pkt"]
