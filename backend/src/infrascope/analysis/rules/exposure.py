"""Exposition d'actifs sensibles d'après la topologie seule."""

from __future__ import annotations

from ipaddress import ip_network

import networkx as nx

from infrascope.model import DeviceType

from ..context import AnalysisContext
from ..models import ElementRef, Evidence, Finding, finding_id
from .base import Rule

_LIMITS = ("Analyse de la topologie déclarée uniquement : les ACL des routeurs, le routage, le "
           "NAT et les règles des firewalls ne sont pas évalués ici (voir la simulation de "
           "chemins). Un firewall sur le chemin n'est pas une preuve de filtrage correct. Les "
           "associations Wi-Fi absentes du modèle ne sont pas prises en compte.")


def untrusted_zones(ctx: AnalysisContext):
    for node in ctx.project.nodes:
        if node.device_type is DeviceType.ZONE and node.properties.get("trust_level") == "untrusted":
            cidr = node.properties.get("cidr")
            net = None
            if isinstance(cidr, str) and cidr.strip():
                try:
                    net = ip_network(cidr.strip(), strict=False)
                except ValueError:
                    net = None
            yield node, net


def entry_points(ctx: AnalysisContext) -> dict[str, str]:
    """Nœud -> raison pour laquelle il est considéré comme un point d'entrée non fiable."""
    entries = {n.id: "Internet" for n in ctx.project.nodes if n.device_type is DeviceType.INTERNET}
    for zone, net in untrusted_zones(ctx):
        entries.setdefault(zone.id, f"zone non fiable « {zone.name} »")
        if net is None:
            continue
        for n in ctx.project.nodes:
            if any(a.ip.version == net.version and a.ip in net for i in n.interfaces for a in i.ip_addresses):
                entries.setdefault(n.id, f"adresse dans la zone non fiable « {zone.name} » ({net})")
    return entries


def exposure(ctx: AnalysisContext):
    entries = entry_points(ctx)
    targets = [n for n in ctx.project.nodes if ctx.is_sensitive(n) and n.id not in entries]
    if not entries or not targets:
        missing = []
        if not entries:
            missing.append("aucun point d'entrée non fiable (équipement « Internet » ou zone de "
                           "confiance « non fiable »)")
        if not targets:
            missing.append("aucun actif sensible (base de données, ou criticité élevée ou critique)")
        yield Finding(
            id=finding_id("EXPO-001", "missing"), rule_id="EXPO-001",
            title="Exposition des actifs sensibles non évaluable",
            description="Le modèle ne déclare " + " ni ".join(missing) + ".",
            severity="info", kind="missing_data",
            affected=[ElementRef(kind="project", id=ctx.project.id, label=ctx.project.name)],
            evidence=[Evidence(field="nodes", value=f"{len(entries)} point(s) d'entrée, {len(targets)} actif(s) sensible(s)")],
            reasoning="Sans point d'entrée et sans cible, aucun chemin d'exposition ne peut être recherché.",
            recommendation=("Ajouter l'équipement « Internet » ou une zone « non fiable », et indiquer "
                            "la criticité des actifs importants."),
            limitations=_LIMITS,
        )
        return
    filtered = ctx.graph.copy()
    filtered.remove_nodes_from([n.id for n in ctx.project.nodes if n.device_type is DeviceType.FIREWALL])
    for target in targets:
        best = None
        for src in sorted(entries):
            if src in filtered and target.id in filtered and nx.has_path(filtered, src, target.id):
                path = nx.shortest_path(filtered, src, target.id)
                if best is None or len(path) < len(best):
                    best = path
        if best is None:
            continue
        names = [ctx.nodes[n].name for n in best]
        src = ctx.nodes[best[0]]
        yield Finding(
            id=finding_id("EXPO-001", target.id), rule_id="EXPO-001",
            title=f"Actif sensible joignable sans firewall : {target.name}",
            description=(f"Le modèle contient un chemin de {src.name} ({entries[src.id]}) vers "
                         f"{target.name} qui ne traverse aucun firewall."),
            severity="critical" if target.criticality == "critical" else "high", kind="potential_risk",
            affected=[ctx.node_ref(target), ctx.node_ref(src)],
            evidence=[Evidence(element=ctx.node_ref(target), field="device_type/criticality",
                               value=f"{target.device_type.value}, criticité {target.criticality or 'non renseignée'}",
                               source=target.source),
                      Evidence(field="edges", value=" → ".join(names))],
            reasoning=(f"{target.name} est sensible (base de données ou criticité élevée). En retirant "
                       "du graphe les équipements de type firewall, il reste relié à un point d'entrée "
                       f"non fiable par le chemin : {' → '.join(names)}. Aucun contrôle de type "
                       "firewall n'est donc déclaré sur ce chemin."),
            recommendation=("Placer l'actif derrière un firewall ou dans une zone dédiée, et vérifier "
                            "les ACL des routeurs du chemin. Si un filtrage existe déjà, le déclarer "
                            "dans le modèle."),
            limitations=_LIMITS,
        )


RULES = [Rule("EXPO-001", "Actif sensible joignable sans firewall", "potential_risk",
              "Chemin du graphe entre Internet (ou une zone non fiable) et un actif sensible, sans firewall.",
              exposure)]
