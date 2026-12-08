"""Lecture tolérante et sûre du XML Packet Tracer.

Environ la moitié des fichiers réels ne sont pas du XML 1.0 bien formé : les bannières
IOS (`banner motd ^C...^C`) y sont stockées avec un octet 0x03 brut, ou sous forme de
références numériques interdites (`&#x3;`), et PT 4.1 ajoute un NUL final
(voir docs/PKT_FEASIBILITY.md). En lecture seule, ces caractères sont remplacés par
U+FFFD avant l'analyse par defusedxml (protection XXE et « billion laughs »).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET

_RAW_CTRL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# Références numériques vers des caractères interdits en XML 1.0 (hors \t \n \r).
_BAD_REF = re.compile(
    rb"&#(?:x0*(?:[0-8bBcCeEfF]|1[0-9a-fA-F])|0*(?:[0-8]|1[124-9]|2[0-9]|3[01]));"
)
_REPLACEMENT = "�".encode()


@dataclass
class ParsedXml:
    root: Element
    replaced_chars: int


def sanitize(xml: bytes) -> tuple[bytes, int]:
    stripped = xml.rstrip(b"\x00")
    count = len(xml) - len(stripped)
    stripped, n1 = _RAW_CTRL.subn(_REPLACEMENT, stripped)
    stripped, n2 = _BAD_REF.subn(b"&#xFFFD;", stripped)
    return stripped, count + n1 + n2


def parse_pt_xml(xml: bytes) -> ParsedXml:
    clean, replaced = sanitize(xml)
    return ParsedXml(SafeET.fromstring(clean), replaced)
