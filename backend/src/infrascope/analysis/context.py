"""Faits dérivés du projet, calculés une fois et partagés par toutes les règles.

Seules des lectures explicites : aucune valeur par défaut d'IOS n'est supposée ici.
Les règles décident elles-mêmes comment qualifier l'absence d'une information.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cached_property

import networkx as nx

from infrascope.model import DeviceType, NetworkNode, NetworkProject

from .models import ElementRef, Evidence


@dataclass
class ConfigLine:
    number: int  # 1-based
    text: str


@dataclass
class VtyBlock:
    header: ConfigLine
    lines: list[ConfigLine]

    def find(self, prefix: str) -> list[ConfigLine]:
        return [l for l in self.lines if l.text.strip().lower().startswith(prefix)]


@dataclass
class AclDef:
    name: str
    lines: list[ConfigLine]       # entrées (permit/deny/remark), dans l'ordre
    defined_at: ConfigLine
    kind: str = "unknown"         # standard | extended | unknown
    numbered: bool = False


def _numbered_kind(name: str) -> str:
    if not name.isdigit():
        return "unknown"
    n = int(name)
    if 1 <= n <= 99 or 1300 <= n <= 1999:
        return "standard"
    if 100 <= n <= 199 or 2000 <= n <= 2699:
        return "extended"
    return "unknown"


@dataclass
class InterfaceBlock:
    header: ConfigLine
    name: str
    lines: list[ConfigLine]

    def access_groups(self) -> list[tuple[str, str, ConfigLine]]:
        out = []
        for l in self.lines:
            t = l.text.split()
            if len(t) >= 4 and t[0].lower() == "ip" and t[1].lower() == "access-group" and t[3].lower() in ("in", "out"):
                out.append((t[2], t[3].lower(), l))
        return out


@dataclass
class IosFacts:
    lines: list[ConfigLine]
    vty: list[VtyBlock] = field(default_factory=list)
    acls: dict[str, AclDef] = field(default_factory=dict)
    interfaces: dict[str, InterfaceBlock] = field(default_factory=dict)  # clé : nom en minuscules

    def top(self, prefix: str) -> list[ConfigLine]:
        return [l for l in self.lines if l.text[:1] not in (" ", "\t")
                and l.text.strip().lower().startswith(prefix)]

    def acl_references(self, name: str) -> list[ConfigLine]:
        """Lignes, hors définition de l'ACL elle-même, où son nom apparaît comme mot."""
        acl = self.acls[name]
        own = {acl.defined_at.number, *(l.number for l in acl.lines)}
        pat = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])", re.IGNORECASE)
        return [l for l in self.lines if l.number not in own and pat.search(l.text)
                and not re.match(r"\s*(access-list|ip access-list)\b", l.text, re.IGNORECASE)]


def parse_ios_facts(config: str) -> IosFacts:
    lines = [ConfigLine(i + 1, t.rstrip()) for i, t in enumerate(config.splitlines())]
    facts = IosFacts(lines=lines)
    block: list[ConfigLine] | None = None
    named: AclDef | None = None
    for line in lines:
        text = line.text
        indented = text[:1] in (" ", "\t")
        low = text.strip().lower()
        if not indented:
            block, named = None, None
            if low.startswith("interface "):
                ib = InterfaceBlock(header=line, name=text.split(None, 1)[1].strip(), lines=[])
                facts.interfaces[ib.name.lower()] = ib
                block = ib.lines
            elif low.startswith("line vty"):
                vb = VtyBlock(header=line, lines=[])
                facts.vty.append(vb)
                block = vb.lines
            elif re.match(r"access-list\s+(\S+)\s+(permit|deny|remark)\b", low):
                name = text.split()[1]
                acl = facts.acls.setdefault(name, AclDef(name=name, lines=[], defined_at=line,
                                                         kind=_numbered_kind(name), numbered=True))
                acl.lines.append(line)
            elif (m := re.match(r"ip access-list\s+(standard|extended)\s+(\S+)", text.strip(), re.IGNORECASE)):
                named = facts.acls.setdefault(m.group(2), AclDef(name=m.group(2), lines=[], defined_at=line,
                                                                 kind=m.group(1).lower()))
            continue
        if block is not None:
            block.append(line)
        elif named is not None and re.match(r"(\d+\s+)?(permit|deny|remark)\b", low):
            named.lines.append(line)
    return facts


class AnalysisContext:
    def __init__(self, project: NetworkProject) -> None:
        self.project = project
        self.nodes = {n.id: n for n in project.nodes}
        self._ios: dict[str, IosFacts | None] = {}

    # -- références lisibles ------------------------------------------------
    def node_ref(self, node: NetworkNode) -> ElementRef:
        return ElementRef(kind="node", id=node.id, label=node.name)

    def config_evidence(self, node: NetworkNode, line: ConfigLine) -> Evidence:
        return Evidence(element=self.node_ref(node), field="running_config",
                        value=f"ligne {line.number} : {line.text.strip()}", source=node.source)

    # -- faits IOS ----------------------------------------------------------
    def ios(self, node: NetworkNode) -> IosFacts | None:
        if node.id not in self._ios:
            cfg = node.properties.get("running_config")
            self._ios[node.id] = parse_ios_facts(cfg) if isinstance(cfg, str) and cfg.strip() else None
        return self._ios[node.id]

    def configured_nodes(self):
        for node in self.project.nodes:
            facts = self.ios(node)
            if facts is not None:
                yield node, facts

    # -- graphe ---------------------------------------------------------------
    @cached_property
    def graph(self) -> nx.MultiGraph:
        g = nx.MultiGraph()
        g.add_nodes_from(self.nodes)
        for e in self.project.edges:
            g.add_edge(e.source_node_id, e.target_node_id, key=e.id)
        return g

    def is_sensitive(self, node: NetworkNode) -> bool:
        return node.device_type is DeviceType.DATABASE or node.criticality in ("high", "critical")
