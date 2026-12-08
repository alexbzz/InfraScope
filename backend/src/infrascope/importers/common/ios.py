"""Analyse minimale de configurations Cisco IOS (texte de `show running-config`).

Réutilisable par l'importeur .pkt et par le futur importeur de configurations texte.
Ne lit que ce qui est explicitement écrit : aucune valeur par défaut IOS n'est supposée.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv6Interface, ip_interface

MASK = "<masqué>"

# Chaque motif capture (préfixe conservé)(secret). Liste explicite, testée une par une.
_SECRET_PATTERNS = [re.compile(p, re.IGNORECASE) for p in (
    r"^(\s*enable\s+(?:secret|password)(?:\s+level\s+\d+)?(?:\s+\d)?\s+)(\S+)",
    r"^(\s*username\s+\S+.*?\s(?:secret|password)(?:\s+\d)?\s+)(\S+)",
    r"^(\s*password(?:\s+\d)?\s+)(\S+)",
    r"^(\s*snmp-server\s+community\s+)(\S+)",
    r"^(\s*(?:authentication\s+)?key-string(?:\s+\d)?\s+)(\S+)",
    r"^(\s*crypto\s+isakmp\s+key(?:\s+\d)?\s+)(\S+)",
    r"^(\s*(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+)?key(?:\s+\d)?\s+)(\S+)",
    r"^(\s*key(?:\s+\d)?\s+)(?!chain\b|config-key\b)(\S+)$",
    r"^(\s*pre-shared-key(?:\s+\S+)*?(?:\s+\d)?\s+)(\S+)$",
    r"^(\s*ip\s+ospf\s+authentication-key(?:\s+\d)?\s+)(\S+)",
    r"^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+md5(?:\s+\d)?\s+)(\S+)",
    r"^(\s*ntp\s+authentication-key\s+\d+\s+md5\s+)(\S+)",
    r"^(\s*ppp\s+(?:chap|pap)\s+password(?:\s+\d)?\s+)(\S+)",
    r"^(\s*ppp\s+pap\s+sent-username\s+\S+\s+password(?:\s+\d)?\s+)(\S+)",
    r"^(\s*standby\s+(?:\d+\s+)?authentication(?:\s+md5\s+key-string)?(?:\s+\d)?\s+)(\S+)",
    r"^(\s*neighbor\s+\S+\s+password(?:\s+\d)?\s+)(\S+)",
    r"^(\s*wpa-psk\s+ascii(?:\s+\d)?\s+)(\S+)",
)]


def mask_secrets(lines: list[str]) -> tuple[list[str], list[int]]:
    """Remplace les secrets par MASK. Retourne (lignes, index des lignes masquées)."""
    out, masked = [], []
    for idx, line in enumerate(lines):
        new = line
        for pat in _SECRET_PATTERNS:
            m = pat.match(new)
            if m:
                new = m.group(1) + MASK + new[m.end(2):]
                break
        if new != line:
            masked.append(idx)
        out.append(new)
    return out, masked


@dataclass
class IosInterface:
    name: str
    line: int
    ip_addresses: list[IPv4Interface | IPv6Interface] = field(default_factory=list)
    shutdown: bool = False
    description: str | None = None
    access_vlan: int | None = None
    dot1q_vlan: int | None = None
    switchport_mode: str | None = None
    dhcp_client: bool = False


@dataclass
class IosStaticRoute:
    line: int
    network: str
    next_hop: str


@dataclass
class IosConfig:
    hostname: str | None = None
    interfaces: list[IosInterface] = field(default_factory=list)
    static_routes: list[IosStaticRoute] = field(default_factory=list)
    unparsed_addresses: list[int] = field(default_factory=list)


_IFACE = re.compile(r"^interface\s+(\S+)\s*$", re.IGNORECASE)
_IP4 = re.compile(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(\s+secondary)?\s*$")
_IP6 = re.compile(r"^ipv6 address\s+([0-9A-Fa-f:]+/\d+)(?:\s+eui-64)?\s*$")
_ROUTE = re.compile(r"^ip route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)")


def parse_ios(lines: list[str]) -> IosConfig:
    cfg = IosConfig()
    current: IosInterface | None = None
    for idx, raw in enumerate(lines):
        line = raw.rstrip()
        if not line.strip() or line.strip() == "!":
            if line.strip() == "!":
                current = None
            continue
        indented = line[0] in " \t"
        text = line.strip()
        if not indented:
            current = None
            m = _IFACE.match(text)
            if m:
                current = IosInterface(name=m.group(1), line=idx)
                cfg.interfaces.append(current)
            elif text.lower().startswith("hostname "):
                cfg.hostname = text.split(None, 1)[1]
            elif (r := _ROUTE.match(text)):
                try:
                    net = ip_interface(f"{r.group(1)}/{r.group(2)}").network
                    cfg.static_routes.append(IosStaticRoute(idx, str(net), r.group(3)))
                except ValueError:
                    cfg.unparsed_addresses.append(idx)
            continue
        if current is None:
            continue
        low = text.lower()
        if (m := _IP4.match(text)):
            try:
                current.ip_addresses.append(ip_interface(f"{m.group(1)}/{m.group(2)}"))
            except ValueError:
                cfg.unparsed_addresses.append(idx)
        elif (m := _IP6.match(text)):
            try:
                current.ip_addresses.append(ip_interface(m.group(1)))
            except ValueError:
                cfg.unparsed_addresses.append(idx)
        elif low == "ip address dhcp":
            current.dhcp_client = True
        elif low == "shutdown":
            current.shutdown = True
        elif low.startswith("description "):
            current.description = text.split(None, 1)[1]
        elif low.startswith("switchport access vlan "):
            current.access_vlan = _vlan(text.split()[-1])
        elif low.startswith("switchport mode "):
            current.switchport_mode = text.split(None, 2)[2]
        elif low.startswith("encapsulation dot1q "):
            current.dot1q_vlan = _vlan(text.split()[2])
    return cfg


def _vlan(s: str) -> int | None:
    return int(s) if s.isdigit() and 1 <= int(s) <= 4094 else None
