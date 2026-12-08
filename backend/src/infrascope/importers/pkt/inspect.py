"""Outil de faisabilité : décode un .pkt et décrit la STRUCTURE de son XML.

Usage :
    python -m infrascope.importers.pkt.inspect fichier.pkt [--xml sortie.xml]

Par défaut, seule la structure est affichée (version, chemins de balises et
nombre d'occurrences, noms d'attributs) : aucune valeur (IP, mots de passe,
configurations) n'est imprimée, le rapport peut donc être partagé.
--xml écrit le XML décodé complet dans un NOUVEAU fichier (jamais le source).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from .codec import PktDecodeError, decode_pkt
from .xmlsafe import parse_pt_xml


def structure_report(xml: bytes, max_paths: int = 400) -> dict:
    root = parse_pt_xml(xml).root
    paths: Counter[str] = Counter()
    attrs: dict[str, set[str]] = {}

    def walk(el, prefix: str) -> None:
        path = f"{prefix}/{el.tag}"
        paths[path] += 1
        if el.attrib:
            attrs.setdefault(path, set()).update(el.attrib.keys())
        for child in el:
            walk(child, path)

    walk(root, "")
    version = root.findtext("VERSION")
    return {
        "root": root.tag,
        "version": version,
        "distinct_paths": len(paths),
        "paths": [
            {"path": p, "count": c, "attributes": sorted(attrs.get(p, ()))}
            for p, c in sorted(paths.items())[:max_paths]
        ],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", type=Path)
    ap.add_argument("--xml", type=Path, help="écrire le XML décodé dans ce nouveau fichier")
    args = ap.parse_args(argv)

    data = args.file.read_bytes()
    t0 = time.perf_counter()
    try:
        decoded = decode_pkt(data)
    except PktDecodeError as exc:
        print(f"ÉCHEC : {exc}", file=sys.stderr)
        return 2
    elapsed = time.perf_counter() - t0

    report = {
        "file_size": len(data),
        "scheme": decoded.scheme,
        "xml_size": len(decoded.xml),
        "decode_seconds": round(elapsed, 2),
        "warnings": decoded.warnings,
        **structure_report(decoded.xml),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))

    if args.xml:
        if args.xml.exists() or args.xml.resolve() == args.file.resolve():
            print(f"refus : {args.xml} existe déjà", file=sys.stderr)
            return 3
        args.xml.write_bytes(decoded.xml)
        print(f"XML écrit dans {args.xml}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
