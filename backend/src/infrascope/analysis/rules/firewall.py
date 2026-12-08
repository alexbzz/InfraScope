"""Règles sur les règles de firewall saisies dans InfraScope (properties.firewall_rules).

Format d'une règle : action (allow|deny), source, destination (« any », IP ou CIDR),
protocol (tcp|udp|icmp|ip|any), port (vide/any, « 80 », « 1000-2000 », « 80,443 »).
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_network

from infrascope.model import DeviceType

from ..context import AnalysisContext
from ..models import Evidence, Finding, finding_id, raise_severity
from .base import Rule

_LIMIT = ("Évaluation des règles telles que saisies dans InfraScope, dans leur ordre. Le "
          "comportement réel dépend du produit (évaluation, NAT, état des connexions, règles "
          "implicites) : il n'est pas simulé ici.")

ANY = "any"


@dataclass(frozen=True)
class ParsedRule:
    index: int
    action: str
    source: IPv4Network | IPv6Network | str
    destination: IPv4Network | IPv6Network | str
    protocol: str
    ports: tuple[tuple[int, int], ...] | str  # ANY ou intervalles
    raw: dict


def _endpoint(v) -> IPv4Network | IPv6Network | str | None:
    if v is None or str(v).strip() == "":
        return None
    s = str(v).strip().lower()
    if s == ANY:
        return ANY
    try:
        return ip_network(s, strict=False)
    except ValueError:
        return None


def _ports(v) -> tuple[tuple[int, int], ...] | str | None:
    if v is None or str(v).strip() == "" or str(v).strip().lower() == ANY:
        return ANY
    out = []
    for part in str(v).replace(" ", "").split(","):
        lo, _, hi = part.partition("-")
        if not lo.isdigit() or (hi and not hi.isdigit()):
            return None
        a, b = int(lo), int(hi or lo)
        if not (0 <= a <= b <= 65535):
            return None
        out.append((a, b))
    return tuple(out)


def parse_rules(rows) -> tuple[list[ParsedRule], list[tuple[int, str]]]:
    rules, invalid = [], []
    for i, row in enumerate(rows if isinstance(rows, list) else []):
        if not isinstance(row, dict):
            invalid.append((i, "règle illisible"))
            continue
        action = str(row.get("action") or "").lower()
        src, dst = _endpoint(row.get("source")), _endpoint(row.get("destination"))
        proto = str(row.get("protocol") or ANY).lower()
        ports = _ports(row.get("port"))
        missing = [n for n, v in (("action", action in ("allow", "deny") or None), ("source", src),
                                  ("destination", dst), ("port", ports)) if v is None]
        if missing or proto not in ("tcp", "udp", "icmp", "ip", ANY):
            invalid.append((i, "champ(s) absent(s) ou illisible(s) : " + ", ".join(missing or ["protocole"])))
            continue
        rules.append(ParsedRule(i, action, src, dst, proto, ports, row))
    return rules, invalid


def _net_covers(a, b) -> bool:
    if a == ANY:
        return True
    if b == ANY:
        return False
    return a.version == b.version and b.subnet_of(a)


def _proto_covers(a: str, b: str) -> bool:
    if a in (ANY, "ip"):
        return True
    return a == b


def _ports_cover(a: ParsedRule, b: ParsedRule) -> bool:
    """Prudent : en cas d'ambiguïté, on considère que a ne couvre PAS b (pas de faux « masquée »)."""
    if a.ports == ANY:
        return True
    if b.protocol not in ("tcp", "udp") or b.ports == ANY:
        return False
    return all(any(lo <= blo and bhi <= hi for lo, hi in a.ports) for blo, bhi in b.ports)


def covers(a: ParsedRule, b: ParsedRule) -> bool:
    """a correspond à tout le trafic auquel b correspond."""
    return (_net_covers(a.source, b.source) and _net_covers(a.destination, b.destination)
            and _proto_covers(a.protocol, b.protocol) and _ports_cover(a, b))


def _rule_text(r: ParsedRule) -> str:
    port = "tous ports" if r.ports == ANY else ",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in r.ports)
    return (f"règle {r.index + 1} : {'autoriser' if r.action == 'allow' else 'refuser'} "
            f"{r.source} → {r.destination} {r.protocol.upper()} {port}")


def _firewalls(ctx: AnalysisContext):
    for node in ctx.project.nodes:
        if node.device_type is DeviceType.FIREWALL and "firewall_rules" in node.properties:
            rules, invalid = parse_rules(node.properties.get("firewall_rules"))
            yield node, rules, invalid


def _ev(ctx, node, text) -> Evidence:
    return Evidence(element=ctx.node_ref(node), field="firewall_rules", value=text, source=node.source)


def permissive(ctx: AnalysisContext):
    for node, rules, invalid in _firewalls(ctx):
        for r in rules:
            if r.action == "allow" and r.source == ANY and r.destination == ANY:
                wide = r.protocol in (ANY, "ip") or r.ports == ANY
                sev = "high" if wide else "medium"
                if node.criticality in ("high", "critical"):
                    sev = raise_severity(sev)
                yield Finding(
                    id=finding_id("FW-001", node.id, str(r.index)), rule_id="FW-001",
                    title="Règle firewall trop permissive",
                    description=f"{node.name} : la {_rule_text(r)} autorise toute source vers toute destination.",
                    severity=sev, kind="suspicious_config", affected=[ctx.node_ref(node)],
                    evidence=[_ev(ctx, node, _rule_text(r))],
                    reasoning=("La source et la destination valent « any »"
                               + (", sans restriction de protocole ou de port" if wide else "")
                               + ". La règle n'apporte donc pas de cloisonnement entre les réseaux "
                               "qu'elle relie."),
                    recommendation=("Remplacer par des règles limitées aux sources, destinations et "
                                    "ports nécessaires, puis terminer par un refus explicite."),
                    limitations=_LIMIT,
                )
        for i, why in invalid:
            yield Finding(
                id=finding_id("FW-001", node.id, "invalid", str(i)), rule_id="FW-001",
                title="Règle firewall incomplète",
                description=f"{node.name} : la règle {i + 1} ne peut pas être évaluée ({why}).",
                severity="info", kind="missing_data", affected=[ctx.node_ref(node)],
                evidence=[_ev(ctx, node, f"règle {i + 1} : {why}")],
                reasoning="Une règle incomplète ne peut être comparée ni aux flux ni aux autres règles.",
                recommendation="Compléter l'action, la source, la destination et le port (vide = tous).",
                limitations="Cette règle est exclue des autres contrôles du firewall.",
            )


def shadowed(ctx: AnalysisContext):
    for node, rules, _ in _firewalls(ctx):
        for j, later in enumerate(rules):
            earlier = next((r for r in rules[:j] if covers(r, later)), None)
            if earlier is None:
                continue
            conflict = earlier.action != later.action
            yield Finding(
                id=finding_id("FW-002", node.id, str(later.index)), rule_id="FW-002",
                title="Règle firewall jamais atteinte",
                description=(f"{node.name} : la règle {later.index + 1} est entièrement couverte par la "
                             f"règle {earlier.index + 1}" + (" d'action contraire." if conflict else ".")),
                severity="medium" if conflict else "low", kind="suspicious_config",
                affected=[ctx.node_ref(node)],
                evidence=[_ev(ctx, node, _rule_text(earlier)), _ev(ctx, node, _rule_text(later))],
                reasoning=("Évaluées dans l'ordre, les règles s'arrêtent à la première correspondance. "
                           f"Tout trafic concerné par la règle {later.index + 1} correspond déjà à la "
                           f"règle {earlier.index + 1}"
                           + (" : l'intention exprimée par la règle masquée n'est jamais appliquée."
                              if conflict else " : la règle masquée est redondante.")),
                recommendation=("Réordonner les règles (la plus spécifique d'abord) ou supprimer la "
                                "règle masquée après vérification de l'intention."),
                limitations=_LIMIT,
            )


RULES = [
    Rule("FW-001", "Règle firewall trop permissive", "suspicious_config",
         "Autorisation de toute source vers toute destination ; règles incomplètes signalées.", permissive),
    Rule("FW-002", "Règle firewall masquée", "suspicious_config",
         "Règle entièrement couverte par une règle précédente (redondante ou contradictoire).", shadowed),
]
