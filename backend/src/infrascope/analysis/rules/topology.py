"""Cohérence entre topologie et adressage."""

from __future__ import annotations

from collections import defaultdict

from ..context import AnalysisContext
from ..models import ElementRef, Evidence, Finding, finding_id
from .base import Rule


def _iref(node, itf) -> ElementRef:
    return ElementRef(kind="interface", id=itf.id, label=f"{node.name} {itf.name}")


def addressing(ctx: AnalysisContext):
    owners: dict[str, list] = defaultdict(list)
    for node in ctx.project.nodes:
        for itf in node.interfaces:
            for addr in itf.ip_addresses:
                ip = addr.ip
                if ip.is_unspecified or ip.is_link_local or ip.is_loopback:
                    continue
                owners[str(ip)].append((node, itf, addr))
    for ip, users in sorted(owners.items()):
        if len({u[0].id for u in users}) < 2:
            continue
        yield Finding(
            id=finding_id("TOPO-001", "dup", ip), rule_id="TOPO-001",
            title=f"Adresse IP en double : {ip}",
            description=f"{ip} est attribuée à {len(users)} interfaces : "
                        + ", ".join(f"{n.name} {i.name}" for n, i, _ in users) + ".",
            severity="medium", kind="confirmed",
            affected=[ElementRef(kind="node", id=n.id, label=n.name) for n, _, _ in users],
            evidence=[Evidence(element=_iref(n, i), field="ip_addresses", value=str(a), source=i.source or n.source)
                      for n, i, a in users],
            reasoning=("Une adresse IP doit être unique dans son réseau. Le modèle attribue la même "
                       "adresse à plusieurs interfaces : c'est une incohérence certaine du modèle, qui "
                       "en réseau réel provoquerait un conflit d'adresse."),
            recommendation="Corriger l'adressage, ou vérifier si l'une des interfaces est en fait inactive.",
            limitations=("Constat sur le modèle seulement. Des réseaux distincts et isolés (VRF, NAT, "
                         "sites séparés) peuvent légitimement réutiliser une adresse : ce cas n'est pas modélisé. "
                         "Une même adresse sur deux interfaces d'un même équipement n'est pas signalée "
                         "(représentation interne de certains équipements Packet Tracer)."),
        )

    ifaces = {(n.id, i.id): (n, i) for n in ctx.project.nodes for i in n.interfaces}
    for e in ctx.project.edges:
        a = ifaces.get((e.source_node_id, e.source_interface_id))
        b = ifaces.get((e.target_node_id, e.target_interface_id))
        if not a or not b:
            continue
        na = [x for x in a[1].ip_addresses if x.version == 4]
        nb = [x for x in b[1].ip_addresses if x.version == 4]
        if not na or not nb or any(x.network == y.network for x in na for y in nb):
            continue
        yield Finding(
            id=finding_id("TOPO-001", "link", e.id), rule_id="TOPO-001",
            title="Interfaces reliées dans des sous-réseaux différents",
            description=f"Le lien {a[0].name} {a[1].name} ↔ {b[0].name} {b[1].name} relie des sous-réseaux différents.",
            severity="low", kind="confirmed",
            affected=[ElementRef(kind="edge", id=e.id, label=f"{a[0].name} ↔ {b[0].name}"),
                      ElementRef(kind="node", id=a[0].id, label=a[0].name),
                      ElementRef(kind="node", id=b[0].id, label=b[0].name)],
            evidence=[Evidence(element=_iref(a[0], a[1]), field="ip_addresses", value=", ".join(map(str, na)), source=a[1].source),
                      Evidence(element=_iref(b[0], b[1]), field="ip_addresses", value=", ".join(map(str, nb)), source=b[1].source)],
            reasoning=("Les deux extrémités d'un lien direct partagent normalement un sous-réseau. "
                       "Aucune adresse IPv4 de l'une n'est dans le sous-réseau de l'autre : le lien ou "
                       "l'adressage du modèle est incohérent."),
            recommendation="Vérifier le câblage déclaré et les adresses des deux interfaces.",
            limitations="Les adresses IPv6 et les interfaces non numérotées (ip unnumbered) ne sont pas comparées.",
        )


RULES = [Rule("TOPO-001", "Incohérence d'adressage", "confirmed",
              "Adresse IP en double ; lien direct entre sous-réseaux différents.", addressing)]
