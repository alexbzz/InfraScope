"""Non-régression sur le corpus public de fichiers Packet Tracer réels (PT 4.1 à 9.0).

Le corpus n'est pas versionné (fichiers tiers). Pour le récupérer, voir
docs/PKT_FEASIBILITY.md §4, puis :
    INFRASCOPE_PKT_CORPUS=~/Work/infrascope-corpus/files .venv/bin/pytest -m corpus
Le XML attendu (empreinte SHA-256) vient de l'oracle pkt_core, voir le manifeste.
"""
import hashlib
import os
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pytest

from infrascope.importers.pkt.codec import decode_pkt
from infrascope.importers.pkt.importer import PktImporter

MANIFEST = Path(__file__).parent / "fixtures" / "pkt_corpus_manifest.tsv"
CORPUS = os.environ.get("INFRASCOPE_PKT_CORPUS")


def _load_manifest():
    lines = [l for l in MANIFEST.read_text().splitlines() if l and not l.startswith("#")]
    header = lines[0].split("\t")
    return [dict(zip(header, l.split("\t"))) for l in lines[1:]]


def _check(args):
    path, row = args
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != row["file_sha256"]:
        return f"{row['filename']}: fichier différent du manifeste"
    try:
        d = decode_pkt(data)
    except Exception as exc:  # noqa: BLE001
        return f"{row['filename']}: {exc}"
    if d.scheme != row["scheme"]:
        return f"{row['filename']}: schéma {d.scheme} au lieu de {row['scheme']}"
    if hashlib.sha256(d.xml).hexdigest() != row["xml_sha256"]:
        return f"{row['filename']}: XML différent de l'oracle"
    return None


@pytest.mark.corpus
@pytest.mark.skipif(not CORPUS, reason="INFRASCOPE_PKT_CORPUS non défini")
def test_corpus_matches_oracle():
    root = Path(CORPUS).expanduser()
    rows = [r for r in _load_manifest() if r["filename"].lower().endswith(".pkt")]  # .pka refusés
    present = [(root / r["filename"], r) for r in rows if (root / r["filename"]).is_file()]
    assert present, f"aucun fichier du manifeste trouvé dans {root}"
    with ProcessPoolExecutor() as ex:
        failures = [f for f in ex.map(_check, present, chunksize=4) if f]
    assert not failures, f"{len(failures)}/{len(present)} échecs :\n" + "\n".join(failures[:20])


def _import(args):
    path, row = args
    data = Path(path).read_bytes()
    try:
        r = PktImporter().parse(data, row["filename"])
    except Exception as exc:  # noqa: BLE001
        return f"{row['filename']}: {type(exc).__name__}: {exc}"
    js = r.project.model_dump_json()
    for n in r.project.nodes:
        cfg = n.properties.get("running_config") or ""
        for line in cfg.splitlines():
            low = line.strip().lower()
            if low.startswith(("enable secret", "enable password")) and "<masqué>" not in line:
                return f"{row['filename']}: secret non masqué sur {n.name}"
    if '"locator":null' in js.replace(" ", "") and r.project.nodes:
        return f"{row['filename']}: provenance sans localisation"
    return None


@pytest.mark.corpus
@pytest.mark.skipif(not CORPUS, reason="INFRASCOPE_PKT_CORPUS non défini")
def test_corpus_imports_without_error():
    root = Path(CORPUS).expanduser()
    present = [(root / r["filename"], r) for r in _load_manifest()
               if (root / r["filename"]).is_file() and r["filename"].lower().endswith(".pkt")]
    assert present
    with ProcessPoolExecutor() as ex:
        failures = [f for f in ex.map(_import, present, chunksize=4) if f]
    assert not failures, f"{len(failures)}/{len(present)} échecs :\n" + "\n".join(failures[:20])
