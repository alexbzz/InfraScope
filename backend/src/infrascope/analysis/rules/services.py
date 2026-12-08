"""Services déclarés sur les équipements (properties.services : port, protocol, name)."""

from __future__ import annotations

from ..context import AnalysisContext
from ..models import Evidence, Finding, finding_id, raise_severity
from .base import Rule

# Protocoles qui transmettent identifiants ou données en clair. (port, protocole) -> (nom, sévérité, alternative)
CLEARTEXT = {
    (21, "tcp"): ("FTP", "medium", "SFTP ou FTPS"),
    (23, "tcp"): ("Telnet", "high", "SSH"),
    (69, "udp"): ("TFTP", "medium", "SFTP/SCP, ou TFTP limité au réseau d'administration"),
    (80, "tcp"): ("HTTP", "low", "HTTPS"),
    (110, "tcp"): ("POP3", "medium", "POP3S (995)"),
    (143, "tcp"): ("IMAP", "medium", "IMAPS (993)"),
    (161, "udp"): ("SNMP v1/v2c", "medium", "SNMPv3"),
    (389, "tcp"): ("LDAP", "medium", "LDAPS (636) ou StartTLS"),
    (513, "tcp"): ("rlogin", "high", "SSH"),
    (514, "tcp"): ("rsh", "high", "SSH"),
    (5900, "tcp"): ("VNC", "medium", "VNC dans un tunnel chiffré, ou une solution chiffrée"),
}


def cleartext_services(ctx: AnalysisContext):
    for node in ctx.project.nodes:
        rows = node.properties.get("services")
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            try:
                port = int(row.get("port"))
            except (TypeError, ValueError):
                continue
            proto = str(row.get("protocol") or "tcp").lower()
            known = CLEARTEXT.get((port, proto))
            if not known:
                continue
            name, sev, alt = known
            if ctx.is_sensitive(node):
                sev = raise_severity(sev)
            label = str(row.get("name") or name)
            yield Finding(
                id=finding_id("SVC-001", node.id, f"{port}/{proto}"), rule_id="SVC-001",
                title=f"Service en clair : {name}",
                description=f"{node.name} déclare le service « {label} » ({port}/{proto.upper()}).",
                severity=sev, kind="potential_risk", affected=[ctx.node_ref(node)],
                evidence=[Evidence(element=ctx.node_ref(node), field="services",
                                   value=f"{label} {port}/{proto}", source=node.source)],
                reasoning=(f"{name} transmet ses échanges sans chiffrement. Quiconque peut observer le "
                           "trafic entre un client et ce service peut lire les identifiants et les "
                           "données, voire les modifier."),
                recommendation=f"Préférer {alt}, et limiter les sources autorisées à joindre ce service.",
                limitations=("Le service est déclaré dans le modèle ; son exposition réelle dépend de qui "
                             "peut le joindre (voir EXPO-001 et la simulation de chemins). Un chiffrement "
                             "ajouté par ailleurs (tunnel, VPN) n'est pas connu du modèle."),
            )


RULES = [Rule("SVC-001", "Service en clair exposé", "potential_risk",
              "Service déclaré utilisant un protocole non chiffré (Telnet, FTP, HTTP…).", cleartext_services)]
