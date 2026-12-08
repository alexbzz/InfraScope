"""Simulation d'un flux dans le modèle : chemins possibles et contrôles rencontrés.

Rien n'est envoyé sur un réseau : on raisonne uniquement sur le projet. Chaque décision cite
la règle ou l'entrée d'ACL qui la fonde ; tout ce qui n'est pas décidable est « inconnu ».
"""

from __future__ import annotations

from ipaddress import IPv4Network, ip_network
from itertools import islice
from typing import Literal

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from infrascope.analysis.context import AnalysisContext
from infrascope.analysis.models import ElementRef, Evidence
from infrascope.analysis.rules.firewall import ANY, parse_rules
from infrascope.analysis.rules.firewall import _rule_text as _fw_text
from infrascope.model import DeviceType, NetworkEdge, NetworkInterface, NetworkNode, NetworkProject

from .acl import evaluate_acl
from .flows import EXTERNAL, UNKNOWN, Addr, Flow, is_non_public

SIMULATION_VERSION = "0.1.0"
DISCLAIMER = ("SIMULATION sur le modèle : aucun paquet n'a été envoyé et aucun équipement réel "
              "n'a été interrogé. Le résultat ne vaut que pour les données déclarées ou importées.")
LIMITATIONS = [
    "Le routage n'est pas simulé : tout chemin du graphe passant par des équipements de transit "
    "(routeur, switch, firewall, point d'accès, cloud, zone) est considéré comme empruntable.",
    "Le NAT, les VLAN (cloisonnement de niveau 2), l'état des connexions et le trafic retour ne "
    "sont pas simulés.",
    "Seules les ACL IOS standard et étendues sont évaluées ; object-groups, ACL réflexives et "
    "syntaxes ASA ou NX-OS donnent un verdict inconnu.",
    "Les postes, serveurs et bases de données ne sont jamais utilisés comme équipements de transit.",
]

TRANSIT = {DeviceType.ROUTER, DeviceType.SWITCH, DeviceType.FIREWALL, DeviceType.WIFI_AP,
           DeviceType.CLOUD, DeviceType.INTERNET, DeviceType.ZONE, DeviceType.OTHER}


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FlowQuery(_M):
    source_node_id: str
    target_node_id: str
    protocol: Literal["tcp", "udp", "icmp"] = "tcp"
    port: int | None = Field(None, ge=0, le=65535)
    source_ip: str | None = Field(None, description="IPv4 ou CIDR remplaçant l'adresse déduite de la source")
    max_paths: int = Field(3, ge=1, le=10)


class HopDecision(_M):
    node: ElementRef
    control: Literal["firewall", "acl_in", "acl_out", "interface", "vty", "service", "transit"]
    verdict: Literal["allow", "deny", "unknown"]
    rule: str | None = None
    reason: str
    evidence: Evidence | None = None


class SimulatedPath(_M):
    nodes: list[ElementRef]
    edge_ids: list[str]
    verdict: Literal["allowed", "blocked", "unknown"]
    decisions: list[HopDecision]
    blocked_at: ElementRef | None = None
    source_address: str
    target_address: str


class FlowSimulation(_M):
    simulation: Literal[True] = True
    engine_version: str = SIMULATION_VERSION
    query: FlowQuery
    verdict: Literal["allowed", "blocked", "unknown", "no_path"]
    summary: str
    paths: list[SimulatedPath]
    truncated: bool
    assumptions: list[str]
    limitations: list[str] = LIMITATIONS
    disclaimer: str = DISCLAIMER


class SimulationError(ValueError):
    pass


def _net_match(net: IPv4Network, addr: Addr) -> bool | None:
    if addr.kind == "unknown":
        return None
    if addr.kind == "external":
        return False if is_non_public(net) else None
    if addr.net.subnet_of(net):
        return True
    return False if not addr.net.overlaps(net) else None


def _iface_on(edge: NetworkEdge | None, node_id: str, ifaces: dict[str, NetworkInterface]) -> NetworkInterface | None:
    if edge is None:
        return None
    iid = edge.source_interface_id if edge.source_node_id == node_id else edge.target_interface_id
    return ifaces.get(iid) if iid else None


class Simulator:
    def __init__(self, project: NetworkProject, ctx: AnalysisContext | None = None) -> None:
        self.project = project
        self.ctx = ctx or AnalysisContext(project)
        self.nodes = self.ctx.nodes
        self.ifaces = {i.id: i for n in project.nodes for i in n.interfaces}
        self.graph = nx.Graph()
        self.graph.add_nodes_from(self.nodes)
        self.edge_for: dict[frozenset, NetworkEdge] = {}
        for e in sorted(project.edges, key=lambda e: e.id):
            if e.source_node_id == e.target_node_id:
                continue
            key = frozenset((e.source_node_id, e.target_node_id))
            if key not in self.edge_for:
                self.edge_for[key] = e
                self.graph.add_edge(e.source_node_id, e.target_node_id)
        self.assumptions: set[str] = set()

    # -- adresses -----------------------------------------------------------
    def address(self, node: NetworkNode, iface: NetworkInterface | None) -> Addr:
        if node.device_type is DeviceType.INTERNET:
            self.assumptions.add("Internet est représenté par une adresse publique quelconque : "
                                 "elle n'appartient à aucune plage privée (RFC 1918, CGNAT, loopback, link-local).")
            return EXTERNAL
        if node.device_type is DeviceType.ZONE:
            cidr = node.properties.get("cidr")
            try:
                net = ip_network(str(cidr).strip(), strict=False) if cidr else None
            except ValueError:
                net = None
            return Addr.of(net, f"zone {node.name} ({net})") if net and net.version == 4 else UNKNOWN
        ordered = ([iface] if iface else []) + [i for i in node.interfaces if i is not iface]
        cands = [a for i in ordered for a in i.ip_addresses if a.version == 4 and not a.ip.is_unspecified]
        cands.sort(key=lambda a: a.ip.is_loopback)  # stable : l'interface du chemin reste en tête
        if not cands:
            return UNKNOWN
        return Addr.of(ip_network(f"{cands[0].ip}/32"), str(cands[0].ip))

    # -- chemins ------------------------------------------------------------
    def node_paths(self, src: str, dst: str, k: int) -> tuple[list[list[str]], bool]:
        allowed = [n for n in self.nodes if n in (src, dst) or self.nodes[n].device_type in TRANSIT]
        view = self.graph.subgraph(allowed)
        try:
            found = list(islice(nx.shortest_simple_paths(view, src, dst), k + 1))
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return [], False
        return found[:k], len(found) > k

    # -- contrôles ------------------------------------------------------------
    def _firewall(self, node: NetworkNode, flow: Flow) -> HopDecision:
        ref = self.ctx.node_ref(node)
        raw = node.properties.get("firewall_rules")
        if not isinstance(raw, list) or not raw:
            return HopDecision(node=ref, control="firewall", verdict="unknown",
                               reason="firewall sans règle déclarée : son comportement est inconnu")
        rules, invalid = parse_rules(raw)
        invalid_idx = {i for i, _ in invalid}
        by_index = {r.index: r for r in rules}
        for i in range(len(raw)):
            if i in invalid_idx:
                return HopDecision(node=ref, control="firewall", verdict="unknown", rule=f"règle {i + 1}",
                                   reason="règle incomplète rencontrée avant toute correspondance")
            r = by_index[i]
            m_src = True if r.source == ANY else (_net_match(r.source, flow.src) if r.source.version == 4 else False)
            m_dst = True if r.destination == ANY else (_net_match(r.destination, flow.dst) if r.destination.version == 4 else False)
            m_proto = r.protocol in (ANY, "ip") or r.protocol == flow.protocol
            if r.ports == ANY:
                m_port = True
            elif flow.protocol not in ("tcp", "udp"):
                m_port = False
            elif flow.port is None:
                m_port = None
            else:
                m_port = any(a <= flow.port <= b for a, b in r.ports)
            vals = (m_src, m_dst, m_proto, m_port)
            text = _fw_text(r)
            ev = Evidence(element=ref, field="firewall_rules", value=text, source=node.source)
            if any(v is False for v in vals):
                continue
            if any(v is None for v in vals):
                return HopDecision(node=ref, control="firewall", verdict="unknown", rule=text, evidence=ev,
                                   reason="impossible de décider si cette règle correspond au flux")
            return HopDecision(node=ref, control="firewall", verdict=r.action, rule=text, evidence=ev,
                               reason="première règle correspondante")
        self.assumptions.add("Un firewall refuse ce qu'aucune de ses règles n'autorise (refus par défaut).")
        return HopDecision(node=ref, control="firewall", verdict="deny",
                           reason="aucune règle ne correspond : refus par défaut supposé")

    def _acl(self, node: NetworkNode, itf: NetworkInterface | None, direction: str, flow: Flow) -> HopDecision | None:
        ios = self.ctx.ios(node)
        if ios is None:
            return None
        control = "acl_in" if direction == "in" else "acl_out"
        ref = self.ctx.node_ref(node)
        groups = [(blk, g) for blk in ios.interfaces.values() for g in blk.access_groups() if g[1] == direction]
        if not groups:
            return None
        if itf is None:
            return HopDecision(node=ref, control=control, verdict="unknown",
                               reason=f"des ACL ({direction}) sont appliquées sur cet équipement, mais "
                                      "l'interface du lien n'est pas précisée")
        mine = [g for blk, g in groups if blk.name.lower() == itf.name.lower()]
        if not mine:
            related = [blk.name for blk, _ in groups
                       if blk.name.lower().startswith(itf.name.lower() + ".") or blk.name.lower().startswith("vlan")]
            if related:
                return HopDecision(node=ref, control=control, verdict="unknown",
                                   reason=f"ACL ({direction}) sur {', '.join(sorted(set(related)))} : "
                                          f"rattachement au passage par {itf.name} inconnu (sous-interface ou VLAN)")
            return None
        name, _, line = mine[-1]
        v = evaluate_acl(ios.acls.get(name), flow)
        entry = v.line.text.strip() if v.line else "refus implicite"
        return HopDecision(
            node=ref, control=control, verdict=v.verdict,
            rule=f"ACL {name} ({direction}) sur {itf.name} : {entry}",
            reason=v.reason, evidence=self.ctx.config_evidence(node, v.line or line))

    def _vty(self, node: NetworkNode, flow: Flow) -> HopDecision | None:
        ios = self.ctx.ios(node)
        if ios is None or flow.protocol != "tcp" or flow.port not in (22, 23):
            return None
        ref = self.ctx.node_ref(node)
        proto = "ssh" if flow.port == 22 else "telnet"
        if not ios.vty:
            return HopDecision(node=ref, control="vty", verdict="deny",
                               reason="aucune ligne VTY configurée : pas d'administration à distance")
        block = ios.vty[0]
        tr = block.find("transport input")
        if tr:
            allowed = tr[-1].text.strip().lower().split()[2:]
            if proto not in allowed and "all" not in allowed:
                return HopDecision(node=ref, control="vty", verdict="deny", rule=tr[-1].text.strip(),
                                   reason=f"{proto} n'est pas autorisé sur les lignes VTY",
                                   evidence=self.ctx.config_evidence(node, tr[-1]))
        ac = [l for l in block.find("access-class") if l.text.strip().lower().endswith(" in")]
        if ac:
            name = ac[-1].text.split()[1]
            v = evaluate_acl(ios.acls.get(name), flow)
            if v.verdict != "allow":
                return HopDecision(node=ref, control="vty", verdict=v.verdict,
                                   rule=f"access-class {name} : {v.line.text.strip() if v.line else 'refus implicite'}",
                                   reason=v.reason, evidence=self.ctx.config_evidence(node, v.line or ac[-1]))
        if not tr:
            return HopDecision(node=ref, control="vty", verdict="unknown", rule=block.header.text.strip(),
                               reason="« transport input » non déclaré : protocoles acceptés selon la version d'IOS",
                               evidence=self.ctx.config_evidence(node, block.header))
        return HopDecision(node=ref, control="vty", verdict="allow", rule=tr[-1].text.strip(),
                           reason=f"{proto} accepté par les lignes VTY"
                                  + (" et autorisé par l'access-class" if ac else " ; aucune access-class"),
                           evidence=self.ctx.config_evidence(node, tr[-1]))

    def _service(self, node: NetworkNode, flow: Flow) -> HopDecision | None:
        if flow.protocol not in ("tcp", "udp") or flow.port is None:
            return None
        rows = node.properties.get("services")
        ref = self.ctx.node_ref(node)
        if isinstance(rows, list) and rows:
            for row in rows:
                if isinstance(row, dict) and str(row.get("port")) == str(flow.port) \
                        and str(row.get("protocol") or "tcp").lower() == flow.protocol:
                    return HopDecision(node=ref, control="service", verdict="allow",
                                       rule=f"{row.get('name') or 'service'} {flow.port}/{flow.protocol}",
                                       reason="service déclaré sur la cible",
                                       evidence=Evidence(element=ref, field="services",
                                                         value=f"{flow.port}/{flow.protocol}", source=node.source))
            return HopDecision(node=ref, control="service", verdict="unknown",
                               reason=f"aucun service {flow.port}/{flow.protocol} déclaré sur la cible")
        return HopDecision(node=ref, control="service", verdict="unknown",
                           reason="aucun service déclaré sur la cible : écoute du port inconnue")

    # -- simulation -----------------------------------------------------------
    def simulate(self, q: FlowQuery) -> FlowSimulation:
        self.assumptions = set()
        if q.source_node_id not in self.nodes or q.target_node_id not in self.nodes:
            raise SimulationError("source ou cible inconnue dans le projet")
        if q.source_node_id == q.target_node_id:
            raise SimulationError("la source et la cible doivent être différentes")
        if q.protocol in ("tcp", "udp") and q.port is None:
            raise SimulationError("un port est requis pour TCP et UDP")
        override = None
        if q.source_ip:
            try:
                net = ip_network(q.source_ip.strip(), strict=False)
            except ValueError:
                raise SimulationError("adresse source invalide") from None
            if net.version != 4:
                raise SimulationError("seules les adresses IPv4 sont simulées")
            override = Addr.of(net)
        flow_port = q.port if q.protocol in ("tcp", "udp") else None
        node_paths, truncated = self.node_paths(q.source_node_id, q.target_node_id, q.max_paths)
        paths = [self._run_path(p, q, override, flow_port) for p in node_paths]
        src, dst = self.nodes[q.source_node_id], self.nodes[q.target_node_id]
        what = f"{q.protocol.upper()}{f' {q.port}' if flow_port is not None else ''}"
        if not paths:
            verdict, summary = "no_path", f"Aucun chemin entre {src.name} et {dst.name} dans le modèle."
        elif any(p.verdict == "allowed" for p in paths):
            verdict = "allowed"
            summary = f"Le flux {what} de {src.name} vers {dst.name} est autorisé sur au moins un chemin du modèle."
        elif any(p.verdict == "unknown" for p in paths):
            verdict = "unknown"
            summary = (f"Le flux {what} de {src.name} vers {dst.name} ne peut pas être tranché : "
                       "des données manquent sur au moins un chemin.")
        else:
            verdict = "blocked"
            summary = f"Le flux {what} de {src.name} vers {dst.name} est bloqué sur tous les chemins trouvés."
        if truncated:
            summary += f" (Seuls les {q.max_paths} chemins les plus courts ont été évalués.)"
        if override is None:
            self.assumptions.add("L'adresse source est la première adresse IPv4 de la source "
                                 "(celle de l'interface du chemin si elle en a une).")
        self.assumptions.add("Le port source est éphémère et inconnu.")
        return FlowSimulation(query=q, verdict=verdict, summary=summary, paths=paths,
                              truncated=truncated, assumptions=sorted(self.assumptions))

    def _run_path(self, path: list[str], q: FlowQuery, override: Addr | None, port: int | None) -> SimulatedPath:
        edges = [self.edge_for[frozenset((a, b))] for a, b in zip(path, path[1:])]
        last = len(path) - 1
        src_node, dst_node = self.nodes[path[0]], self.nodes[path[-1]]
        src = override or self.address(src_node, _iface_on(edges[0], path[0], self.ifaces))
        dst = self.address(dst_node, _iface_on(edges[-1], path[-1], self.ifaces))
        flow = Flow(src, dst, q.protocol, port)
        decisions: list[HopDecision] = []
        for idx, nid in enumerate(path):
            node = self.nodes[nid]
            ref = self.ctx.node_ref(node)
            in_if = _iface_on(edges[idx - 1], nid, self.ifaces) if idx > 0 else None
            out_if = _iface_on(edges[idx], nid, self.ifaces) if idx < last else None
            for itf in (in_if, out_if):
                if itf is not None and itf.status == "admin_down":
                    decisions.append(HopDecision(node=ref, control="interface", verdict="deny",
                                                 rule=itf.name, reason="interface désactivée (shutdown)"))
            if 0 < idx < last and node.device_type is DeviceType.OTHER:
                decisions.append(HopDecision(node=ref, control="transit", verdict="unknown",
                                             reason="équipement de type « Autre » : rôle et filtrage inconnus"))
            if 0 < idx < last and node.device_type is DeviceType.FIREWALL:
                decisions.append(self._firewall(node, flow))
            if idx > 0:
                d = self._acl(node, in_if, "in", flow)
                if d:
                    decisions.append(d)
            if 0 < idx < last:
                d = self._acl(node, out_if, "out", flow)
                if d:
                    decisions.append(d)
            if idx == last:
                d = self._vty(node, flow) or self._service(node, flow)
                if d:
                    decisions.append(d)
        deny = next((d for d in decisions if d.verdict == "deny"), None)
        verdict = "blocked" if deny else ("unknown" if any(d.verdict == "unknown" for d in decisions) else "allowed")
        return SimulatedPath(nodes=[self.ctx.node_ref(self.nodes[n]) for n in path],
                             edge_ids=[e.id for e in edges], verdict=verdict, decisions=decisions,
                             blocked_at=deny.node if deny else None,
                             source_address=str(src), target_address=str(dst))


def simulate_flow(project: NetworkProject, query: FlowQuery) -> FlowSimulation:
    return Simulator(project).simulate(query)
