"""Évaluation d'ACL Cisco IOS (standard et étendues) pour un flux simulé.

Logique à trois valeurs : True (correspond), False (ne correspond pas), None (impossible à
décider avec les données du modèle). La première entrée qui correspond décide ; une entrée
indécidable rencontrée avant rend le verdict « inconnu ». Refus implicite en fin d'ACL.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from infrascope.analysis.context import AclDef, ConfigLine

from .flows import Addr, Flow, is_non_public

Tri = bool | None

PORT_NAMES = {
    "echo": 7, "discard": 9, "daytime": 13, "chargen": 19, "ftp-data": 20, "ftp": 21, "ssh": 22,
    "telnet": 23, "smtp": 25, "time": 37, "nameserver": 42, "whois": 43, "tacacs": 49, "domain": 53,
    "bootps": 67, "bootpc": 68, "tftp": 69, "gopher": 70, "finger": 79, "www": 80, "hostname": 101,
    "pop2": 109, "pop3": 110, "sunrpc": 111, "ident": 113, "nntp": 119, "ntp": 123,
    "netbios-ns": 137, "netbios-dgm": 138, "netbios-ss": 139, "snmp": 161, "snmptrap": 162,
    "xdmcp": 177, "bgp": 179, "irc": 194, "mobile-ip": 434, "pim-auto-rp": 496, "isakmp": 500,
    "exec": 512, "biff": 512, "login": 513, "who": 513, "cmd": 514, "syslog": 514, "lpd": 515,
    "talk": 517, "rip": 520, "uucp": 540, "klogin": 543, "kshell": 544,
}
PROTO_NUMBERS = {"1": "icmp", "6": "tcp", "17": "udp"}
ICMP_ECHO_NAMES = {"echo"}
ICMP_OTHER_NAMES = {"echo-reply", "unreachable", "time-exceeded", "redirect", "parameter-problem",
                    "source-quench", "timestamp-request", "timestamp-reply", "information-request",
                    "information-reply", "mask-request", "mask-reply", "router-advertisement",
                    "router-solicitation", "traceroute", "host-unreachable", "net-unreachable",
                    "port-unreachable", "packet-too-big", "administratively-prohibited", "ttl-exceeded"}
IGNORED_FLAGS = {"log", "log-input"}


@dataclass(frozen=True)
class AclVerdict:
    verdict: str              # allow | deny | unknown
    line: ConfigLine | None   # entrée décisive (None = refus implicite)
    reason: str


class _Unparsable(Exception):
    pass


def _ip(tok: str) -> int:
    try:
        return int(IPv4Address(tok))
    except ValueError:
        raise _Unparsable(tok) from None


def _addr_spec(toks: list[str], i: int, need_wildcard: bool) -> tuple[tuple[int, int] | None, int]:
    """Renvoie ((base, wildcard) ou None pour « any », index suivant)."""
    if i >= len(toks):
        raise _Unparsable("adresse manquante")
    t = toks[i].lower()
    if t == "any":
        return None, i + 1
    if t == "host":
        return (_ip(toks[i + 1]), 0), i + 2
    if t in ("object-group", "addrgroup"):
        raise _Unparsable("object-group")
    base = _ip(toks[i])
    if i + 1 < len(toks):
        try:
            wc = _ip(toks[i + 1])
            return (base, wc), i + 2
        except _Unparsable:
            pass
    if need_wildcard:
        raise _Unparsable("masque générique manquant")
    return (base, 0), i + 1


def _port(tok: str) -> int:
    if tok.isdigit():
        return int(tok)
    if tok.lower() in PORT_NAMES:
        return PORT_NAMES[tok.lower()]
    raise _Unparsable(f"port {tok}")


def _port_op(toks: list[str], i: int):
    """Renvoie (prédicat sur un port, index suivant) ou (None, i) s'il n'y a pas d'opérateur."""
    if i >= len(toks):
        return None, i
    op = toks[i].lower()
    if op == "eq":
        ports, j = [], i + 1
        while j < len(toks):
            try:
                ports.append(_port(toks[j]))
                j += 1
            except _Unparsable:
                break
        if not ports:
            raise _Unparsable("eq sans port")
        return (lambda p, s=frozenset(ports): p in s), j
    if op in ("neq", "lt", "gt"):
        v = _port(toks[i + 1])
        f = {"neq": lambda p: p != v, "lt": lambda p: p < v, "gt": lambda p: p > v}[op]
        return f, i + 2
    if op == "range":
        a, b = _port(toks[i + 1]), _port(toks[i + 2])
        return (lambda p: a <= p <= b), i + 3
    return None, i


def match_address(spec: tuple[int, int] | None, addr: Addr) -> Tri:
    if spec is None:
        return True
    base, wc = spec
    mask = ~wc & 0xFFFFFFFF
    contiguous = ((wc + 1) & wc) == 0
    if addr.kind == "unknown":
        return None
    if addr.kind == "external":
        if not contiguous:
            return None
        net = IPv4Network((base & mask, bin(mask).count("1")))
        return False if is_non_public(net) else None
    net = addr.net
    if net.prefixlen == 32 or not contiguous:
        if net.prefixlen != 32:
            return None
        return (int(net.network_address) & mask) == (base & mask)
    entry = IPv4Network((base & mask, bin(mask).count("1")))
    if net.subnet_of(entry):
        return True
    if not net.overlaps(entry):
        return False
    return None


def _and(*vals: Tri) -> Tri:
    if any(v is False for v in vals):
        return False
    if any(v is None for v in vals):
        return None
    return True


def match_entry(text: str, kind: str, numbered: bool, flow: Flow) -> tuple[str, Tri]:
    """Analyse une entrée et renvoie (action, correspondance). Lève _Unparsable."""
    toks = text.split()
    if numbered:
        toks = toks[2:]  # « access-list N »
    elif toks and toks[0].isdigit():
        toks = toks[1:]  # numéro de séquence
    if not toks or toks[0].lower() not in ("permit", "deny"):
        raise _Unparsable("action")
    action = "allow" if toks[0].lower() == "permit" else "deny"
    if kind == "standard":
        spec, j = _addr_spec(toks, 1, need_wildcard=False)
        rest = [t.lower() for t in toks[j:]]
        if any(t not in IGNORED_FLAGS for t in rest):
            raise _Unparsable("option " + " ".join(rest))
        return action, match_address(spec, flow.src)
    if kind != "extended":
        raise _Unparsable("type d'ACL inconnu")
    proto = toks[1].lower()
    proto = PROTO_NUMBERS.get(proto, proto)
    if proto == "ip":
        m_proto: Tri = True
    elif proto in ("tcp", "udp", "icmp"):
        m_proto = proto == flow.protocol
    elif proto.isdigit() or proto.isalpha():
        m_proto = False  # gre, ospf, esp… : jamais le protocole du flux simulé
    else:
        raise _Unparsable("protocole")
    src, j = _addr_spec(toks, 2, need_wildcard=True)
    sport, j = _port_op(toks, j) if proto in ("tcp", "udp") else (None, j)
    dst, j = _addr_spec(toks, j, need_wildcard=True)
    dport, j = _port_op(toks, j) if proto in ("tcp", "udp") else (None, j)
    m_flags: Tri = True
    for t in (x.lower() for x in toks[j:]):
        if t in IGNORED_FLAGS:
            continue
        if t == "established" and proto == "tcp":
            m_flags = _and(m_flags, False)  # ne correspond pas à l'ouverture d'une connexion
        elif proto == "icmp" and t in ICMP_ECHO_NAMES:
            m_flags = _and(m_flags, True)
        elif proto == "icmp" and (t in ICMP_OTHER_NAMES or t.isdigit()):
            m_flags = _and(m_flags, t == "8")
        else:
            raise _Unparsable(f"option {t}")
    m_sport: Tri = None if sport is not None else True  # port source éphémère : inconnu
    if dport is None:
        m_dport: Tri = True
    elif flow.port is None:
        m_dport = None
    else:
        m_dport = dport(flow.port)
    if m_proto is False:
        return action, False
    return action, _and(m_proto, match_address(src, flow.src), m_sport,
                        match_address(dst, flow.dst), m_dport, m_flags)


def evaluate_acl(acl: AclDef | None, flow: Flow) -> AclVerdict:
    if acl is None:
        return AclVerdict("unknown", None, "ACL référencée mais absente de la configuration "
                                         "(sous IOS, une ACL inexistante laisse tout passer ; non supposé ici)")
    for line in acl.lines:
        if "remark" in line.text.lower().split()[:3]:
            continue
        try:
            action, m = match_entry(line.text.strip(), acl.kind, acl.numbered, flow)
        except (_Unparsable, IndexError) as exc:
            return AclVerdict("unknown", line, f"entrée non interprétée ({exc})")
        if m is True:
            return AclVerdict(action, line, "première entrée correspondante")
        if m is None:
            return AclVerdict("unknown", line, "impossible de décider si cette entrée correspond "
                                               "(adresse ou port inconnus, plages qui se recouvrent)")
    return AclVerdict("deny", None, "aucune entrée ne correspond : refus implicite en fin d'ACL")
