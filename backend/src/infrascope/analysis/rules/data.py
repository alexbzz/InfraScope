"""Informations manquantes qui empêchent une conclusion fiable."""

from __future__ import annotations

from infrascope.model import Confidence, DeviceType

from ..context import AnalysisContext
from ..models import ElementRef, Evidence, Finding, finding_id
from .base import Rule

L3 = {DeviceType.ROUTER, DeviceType.FIREWALL, DeviceType.SERVER, DeviceType.WORKSTATION, DeviceType.DATABASE}
MAX_EVIDENCE = 50


def _group(ctx, key, title, items, reasoning, recommendation, impact):
    if not items:
        return None
    refs = [ref for ref, _ in items]
    return Finding(
        id=finding_id("DATA-001", key), rule_id="DATA-001",
        title=f"{title} ({len(items)})", description=f"{len(items)} élément(s) concerné(s).",
        severity="info", kind="missing_data", affected=refs[:200],
        evidence=[ev for _, ev in items][:MAX_EVIDENCE], reasoning=reasoning,
        recommendation=recommendation, limitations=impact,
    )


def missing(ctx: AnalysisContext):
    p = ctx.project
    ref = ctx.node_ref
    fw = [(ref(n), Evidence(element=ref(n), field="firewall_rules", value="absentes", source=n.source))
          for n in p.nodes if n.device_type is DeviceType.FIREWALL
          and not n.properties.get("firewall_rules") and not n.properties.get("running_config")]
    noip = [(ref(n), Evidence(element=ref(n), field="interfaces", value="aucune adresse IP", source=n.source))
            for n in p.nodes if n.device_type in L3 and not any(i.ip_addresses for i in n.interfaces)]
    edges = [(ElementRef(kind="edge", id=e.id, label=f"{ctx.nodes[e.source_node_id].name} ↔ {ctx.nodes[e.target_node_id].name}"),
              Evidence(field="edges", value="interface non précisée"))
             for e in p.edges if not e.source_interface_id or not e.target_interface_id]
    other = [(ref(n), Evidence(element=ref(n), field="device_type", value=str(n.properties.get("pt_type") or "other"), source=n.source))
             for n in p.nodes if n.device_type is DeviceType.OTHER]
    unknown_if = [(ref(n), Evidence(element=ElementRef(kind="interface", id=i.id, label=f"{n.name} {i.name}"),
                                     field="name", value="nom inconnu", source=i.source))
                  for n in p.nodes for i in n.interfaces if i.confidence is Confidence.UNKNOWN]
    zones = [(ref(n), Evidence(element=ref(n), field="trust_level/cidr", value="incomplet", source=n.source))
             for n in p.nodes if n.device_type is DeviceType.ZONE
             and (not n.properties.get("trust_level") or not n.properties.get("cidr"))]
    groups = [
        ("fw", "Firewall sans règle déclarée", fw,
         "Sans règles ni configuration, le rôle de filtrage du firewall ne peut pas être évalué.",
         "Saisir les règles du firewall dans l'ordre d'évaluation.",
         "FW-001/FW-002 n'évaluent rien pour ces équipements ; EXPO-001 les considère seulement comme présents."),
        ("noip", "Équipement sans adresse IP", noip,
         "Sans adresse, l'équipement ne peut être rattaché à aucun sous-réseau ni à aucune zone par CIDR.",
         "Renseigner les adresses des interfaces.",
         "TOPO-001 et l'appartenance aux zones ne couvrent pas ces équipements."),
        ("edges", "Lien sans interface précisée", edges,
         "Un lien sans interface ne permet pas de vérifier la cohérence de l'adressage de ses extrémités.",
         "Préciser les interfaces dans le panneau du lien.",
         "La vérification « sous-réseaux différents » de TOPO-001 ignore ces liens."),
        ("other", "Équipement de type « Autre »", other,
         "Le rôle de l'équipement est inconnu : il n'est traité ni comme actif sensible ni comme contrôle.",
         "Choisir un type InfraScope si l'équipement a un rôle réseau.",
         "Aucune règle spécifique à un type ne s'applique."),
        ("unknown_if", "Interface au nom inconnu", unknown_if,
         "Le nom de l'interface n'a pas pu être déterminé à l'import.",
         "Renommer l'interface dans l'éditeur.",
         "Les correspondances avec la configuration (ACL appliquées, VLAN) peuvent manquer."),
        ("zones", "Zone incomplète", zones,
         "Sans niveau de confiance ni plage d'adresses, la zone ne participe pas à l'analyse d'exposition.",
         "Renseigner le niveau de confiance et la plage CIDR de la zone.",
         "EXPO-001 ignore ces zones."),
    ]
    for key, title, items, reasoning, reco, impact in groups:
        f = _group(ctx, key, title, items, reasoning, reco, impact)
        if f:
            yield f


RULES = [Rule("DATA-001", "Informations manquantes", "missing_data",
              "Ce qui empêche de conclure : firewall sans règle, équipement sans adresse, lien sans interface…",
              missing)]
