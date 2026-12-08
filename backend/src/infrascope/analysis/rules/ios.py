"""Règles sur les configurations Cisco IOS (texte de la configuration courante, secrets masqués)."""

from __future__ import annotations

import re

from ..context import AnalysisContext
from ..models import Finding, finding_id, raise_severity
from .base import Rule

_CONFIG_LIMIT = ("Analyse du texte de la configuration courante importée ou saisie ; la "
                 "configuration réellement active sur l'équipement peut différer.")


def _bump(node, sev):
    return raise_severity(sev) if node.criticality in ("high", "critical") else sev


def enable_password(ctx: AnalysisContext):
    for node, ios in ctx.configured_nodes():
        weak = ios.top("enable password") + [
            l for l in ios.top("username ") if re.search(r"\spassword\s", l.text, re.IGNORECASE)]
        if not weak:
            continue
        yield Finding(
            id=finding_id("IOS-001", node.id), rule_id="IOS-001",
            title="Mot de passe stocké avec un chiffrement faible",
            description=f"{node.name} utilise « enable password » ou « username … password » au lieu de « secret ».",
            severity=_bump(node, "medium"), kind="suspicious_config",
            affected=[ctx.node_ref(node)], evidence=[ctx.config_evidence(node, l) for l in weak],
            reasoning=("Avec « password », IOS conserve le mot de passe en clair, ou sous le type 7, "
                       "réversible, si « service password-encryption » est actif. Avec « secret », il "
                       "conserve un hachage. Toute personne qui obtient une copie de la configuration "
                       "peut donc retrouver le mot de passe."),
            recommendation=("Remplacer par « enable secret » et « username … secret », avec un hachage "
                            "moderne (algorithm-type scrypt, type 9) si la version d'IOS le permet ; puis "
                            "supprimer « enable password »."),
            limitations=(_CONFIG_LIMIT + " La valeur est masquée à l'import : son type de chiffrement "
                         "(0 ou 7) n'est pas évalué."),
        )


def _transport(block) -> list[str] | None:
    lines = block.find("transport input")
    if not lines:
        return None
    return lines[-1].text.strip().lower().split()[2:]


def vty_telnet(ctx: AnalysisContext):
    for node, ios in ctx.configured_nodes():
        for block in ios.vty:
            proto = _transport(block)
            if proto is not None and ("telnet" in proto or "all" in proto):
                yield Finding(
                    id=finding_id("IOS-002", node.id, str(block.header.number)), rule_id="IOS-002",
                    title="Telnet autorisé pour l'administration",
                    description=f"{node.name} accepte Telnet sur « {block.header.text.strip()} ».",
                    severity=_bump(node, "high"), kind="suspicious_config",
                    affected=[ctx.node_ref(node)],
                    evidence=[ctx.config_evidence(node, block.header),
                              *(ctx.config_evidence(node, l) for l in block.find("transport input"))],
                    reasoning=("La ligne « transport input » autorise explicitement Telnet. Telnet "
                               "transmet identifiants et commandes en clair : toute personne capable "
                               "d'observer le trafic peut les lire."),
                    recommendation=("Générer des clés RSA, activer « ip ssh version 2 » et limiter les "
                                    "lignes VTY à « transport input ssh »."),
                    limitations=_CONFIG_LIMIT,
                )
        undeclared = [b for b in ios.vty if _transport(b) is None and not b.find("no login")]
        if undeclared:
            yield Finding(
                id=finding_id("IOS-002", node.id, "undeclared"), rule_id="IOS-002",
                title="Protocoles d'administration non déclarés",
                description=(f"{node.name} ne précise pas « transport input » sur "
                             f"{len(undeclared)} bloc(s) de lignes VTY."),
                severity="low", kind="potential_risk", affected=[ctx.node_ref(node)],
                evidence=[ctx.config_evidence(node, b.header) for b in undeclared],
                reasoning=("Sans « transport input », les protocoles acceptés sont ceux par défaut "
                           "de la plateforme. Sur de nombreuses versions d'IOS, Telnet en fait partie."),
                recommendation="Déclarer explicitement « transport input ssh ».",
                limitations=(_CONFIG_LIMIT + " Le comportement par défaut dépend du modèle et de "
                             "la version d'IOS, que le modèle ne permet pas de déterminer : ce "
                             "résultat n'affirme pas que Telnet est actif."),
            )


def vty_access_class(ctx: AnalysisContext):
    for node, ios in ctx.configured_nodes():
        open_blocks = [b for b in ios.vty if not b.find("access-class")
                       and _transport(b) != ["none"] and not b.find("no login")]
        if not open_blocks:
            continue
        yield Finding(
            id=finding_id("IOS-003", node.id), rule_id="IOS-003",
            title="Administration à distance sans restriction de source",
            description=f"{node.name} : lignes VTY sans « access-class ».",
            severity=_bump(node, "low"), kind="potential_risk", affected=[ctx.node_ref(node)],
            evidence=[ctx.config_evidence(node, b.header) for b in open_blocks],
            reasoning=("Aucune « access-class » ne limite les adresses autorisées à ouvrir une "
                       "session d'administration. Toute machine qui peut joindre l'équipement peut "
                       "tenter de s'authentifier."),
            recommendation=("Appliquer sur les lignes VTY une ACL qui n'autorise que le réseau "
                            "d'administration (« access-class <ACL> in »)."),
            limitations=(_CONFIG_LIMIT + " Un filtrage ailleurs sur le chemin (ACL d'interface, "
                         "firewall) peut déjà restreindre l'accès ; il n'est pas évalué ici."),
        )


def snmp_community(ctx: AnalysisContext):
    for node, ios in ctx.configured_nodes():
        for line in ios.top("snmp-server community"):
            tokens = line.text.split()
            mode = tokens[3].upper() if len(tokens) > 3 and tokens[3].upper() in ("RO", "RW") else "RO"
            has_acl = len(tokens) > (4 if len(tokens) > 3 and tokens[3].upper() in ("RO", "RW") else 3)
            sev = "high" if mode == "RW" else "medium"
            if has_acl:
                sev = "medium" if mode == "RW" else "low"
            yield Finding(
                id=finding_id("IOS-004", node.id, str(line.number)), rule_id="IOS-004",
                title=f"SNMP v1/v2c avec communauté ({'lecture-écriture' if mode == 'RW' else 'lecture seule'})",
                description=f"{node.name} déclare une communauté SNMP{' restreinte par une ACL' if has_acl else ''}.",
                severity=_bump(node, sev), kind="suspicious_config", affected=[ctx.node_ref(node)],
                evidence=[ctx.config_evidence(node, line)],
                reasoning=("En SNMP v1 et v2c, la communauté sert de mot de passe et circule en clair. "
                           + ("En mode RW, elle permet de modifier la configuration. " if mode == "RW" else "")
                           + ("Une ACL limite les sources autorisées." if has_acl else "Aucune ACL ne limite les sources.")),
                recommendation=("Passer à SNMPv3 (authPriv). À défaut : mode RO, communauté longue et "
                                "aléatoire, et ACL limitant les sources aux serveurs de supervision."),
                limitations=_CONFIG_LIMIT + " La valeur de la communauté est masquée et n'est pas évaluée.",
            )


# ACL créées par le système lui-même et utilisées implicitement (non référencées dans le texte).
SYSTEM_ACLS = {"sl_def_acl"}  # IOS-XE, Smart Licensing

_PERMIT_ALL = re.compile(r"^\s*(?:access-list\s+\S+\s+|\d+\s+)?permit\s+(?:ip\s+any\s+any|any)\s*$", re.IGNORECASE)


def acl_hygiene(ctx: AnalysisContext):
    for node, ios in ctx.configured_nodes():
        for name, acl in sorted(ios.acls.items()):
            entries = [l for l in acl.lines if not re.search(r"\bremark\b", l.text, re.IGNORECASE)]
            if entries and _PERMIT_ALL.match(entries[0].text):
                yield Finding(
                    id=finding_id("IOS-005", node.id, name, "permit-all"), rule_id="IOS-005",
                    title=f"ACL « {name} » : tout est autorisé dès la première entrée",
                    description=f"Sur {node.name}, la première entrée de l'ACL « {name} » autorise tout le trafic.",
                    severity=_bump(node, "medium"), kind="suspicious_config", affected=[ctx.node_ref(node)],
                    evidence=[ctx.config_evidence(node, entries[0])],
                    reasoning=("Les ACL sont évaluées dans l'ordre, et la première correspondance "
                               "s'applique. Une première entrée « permit any » autorise tout, donc les "
                               "entrées suivantes ne servent à rien."),
                    recommendation=("Placer les entrées spécifiques avant tout « permit any », ou "
                                    "remplacer celui-ci par les seuls flux nécessaires."),
                    limitations=_CONFIG_LIMIT,
                )
            if name.lower() not in SYSTEM_ACLS and not ios.acl_references(name):
                yield Finding(
                    id=finding_id("IOS-005", node.id, name, "unused"), rule_id="IOS-005",
                    title=f"ACL « {name} » déclarée mais jamais utilisée",
                    description=f"Sur {node.name}, l'ACL « {name} » n'est référencée nulle part dans la configuration.",
                    severity="low", kind="suspicious_config", affected=[ctx.node_ref(node)],
                    evidence=[ctx.config_evidence(node, acl.defined_at)],
                    reasoning=("Le nom de l'ACL n'apparaît dans aucune autre ligne (ip access-group, "
                               "access-class, NAT, route-map…). Le filtrage qu'elle décrit n'est donc "
                               "probablement pas appliqué."),
                    recommendation=("Vérifier l'intention : l'appliquer (« ip access-group … in|out ») "
                                    "ou la supprimer pour éviter une fausse impression de protection."),
                    limitations=(_CONFIG_LIMIT + " Une référence sous une forme non textuelle, ou depuis "
                                 "un autre équipement, ne serait pas détectée. Les ACL créées par le système "
                                 "(sl_def_acl d'IOS-XE) sont ignorées."),
                )


RULES = [
    Rule("IOS-001", "Mot de passe stocké avec un chiffrement faible", "suspicious_config",
         "« enable password » ou « username … password » au lieu de « secret ».", enable_password),
    Rule("IOS-002", "Telnet autorisé sur les lignes VTY", "suspicious_config",
         "« transport input telnet/all », ou protocoles non déclarés (risque potentiel).", vty_telnet),
    Rule("IOS-003", "Lignes VTY sans access-class", "potential_risk",
         "Administration à distance ouverte à toute source.", vty_access_class),
    Rule("IOS-004", "Communauté SNMP v1/v2c", "suspicious_config",
         "Communauté SNMP en clair, gravité selon RO/RW et ACL.", snmp_community),
    Rule("IOS-005", "Hygiène des ACL", "suspicious_config",
         "ACL qui autorise tout dès la première entrée, ou ACL jamais utilisée.", acl_hygiene),
]
