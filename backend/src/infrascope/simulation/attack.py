"""Attack Path Explorer : scénarios HYPOTHÉTIQUES de progression dans le modèle.

Une étape « A → B » signifie seulement : si A était contrôlé par un attaquant, le modèle
n'empêche pas A de joindre un service déclaré de B. On suppose ensuite, par hypothèse, que B
pourrait être contrôlé à son tour. Aucune technique d'exploitation n'est décrite ni testée.
"""

from __future__ import annotations

from itertools import islice
from typing import Literal

import networkx as nx
from pydantic import BaseModel, ConfigDict, Field

from infrascope.analysis import analyze
from infrascope.analysis.models import ElementRef
from infrascope.analysis.rules.exposure import entry_points
from infrascope.model import DeviceType, NetworkProject

from .paths import DISCLAIMER as FLOW_DISCLAIMER
from .paths import FlowQuery, HopDecision, Simulator

ATTACK_VERSION = "0.1.0"
DISCLAIMER = ("SCÉNARIOS HYPOTHÉTIQUES calculés sur le modèle. Ils indiquent des enchaînements "
              "d'accès réseau que les contrôles déclarés n'empêchent pas ; ils ne prouvent ni "
              "l'existence d'une vulnérabilité, ni qu'une attaque est possible. " + FLOW_DISCLAIMER)
LIMITATIONS = [
    "Seuls les services déclarés (propriété « Services exposés ») et l'administration à distance "
    "des configurations IOS (lignes VTY) sont considérés comme des points d'accès ; aucun service "
    "n'est supposé ailleurs.",
    "Le passage d'un équipement à l'autre est une hypothèse : il ne tient pas compte de "
    "l'authentification, des correctifs ni de la configuration des services.",
    "Les limites de la simulation de flux s'appliquent à chaque étape (routage, NAT, VLAN non simulés).",
]
MAX_DEPTH = 4
MAX_FLOW_EVALS = 3000
FILTERING = {DeviceType.ROUTER, DeviceType.FIREWALL, DeviceType.SWITCH}


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AttackQuery(_M):
    entry_node_ids: list[str] = Field(default_factory=list, description="vide = Internet et zones non fiables")
    target_node_ids: list[str] = Field(default_factory=list, description="vide = actifs sensibles")
    max_paths: int = Field(5, ge=1, le=20)
    max_depth: int = Field(MAX_DEPTH, ge=1, le=6)


class Service(_M):
    port: int
    protocol: Literal["tcp", "udp"]
    name: str
    origin: Literal["declared", "ios_vty"]


class AttackStep(_M):
    source: ElementRef
    target: ElementRef
    service: Service
    flow_verdict: Literal["allowed", "unknown"]
    network_path: list[ElementRef]
    edge_ids: list[str]
    controls: list[HopDecision]
    aggravating: list[str]
    hypothesis: str
    mitigation: str


class AttackPath(_M):
    id: str
    rank: int
    entry: ElementRef
    target: ElementRef
    steps: list[AttackStep]
    unknown_steps: int
    summary: str


class AttackPathReport(_M):
    simulation: Literal[True] = True
    engine_version: str = ATTACK_VERSION
    query: AttackQuery
    entries: list[ElementRef]
    targets: list[ElementRef]
    paths: list[AttackPath]
    status: Literal["paths_found", "no_path", "missing_data"]
    message: str
    truncated: bool
    flow_evaluations: int
    limitations: list[str] = LIMITATIONS
    disclaimer: str = DISCLAIMER


def services_of(project_node, sim: Simulator) -> list[Service]:
    out: list[Service] = []
    rows = project_node.properties.get("services")
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        proto = str(row.get("protocol") or "tcp").lower()
        if proto in ("tcp", "udp") and 0 <= port <= 65535:
            out.append(Service(port=port, protocol=proto, name=str(row.get("name") or f"{port}/{proto}"),
                               origin="declared"))
    ios = sim.ctx.ios(project_node)
    if ios and ios.vty and not any(s.port in (22, 23) and s.protocol == "tcp" for s in out):
        tr = ios.vty[0].find("transport input")
        allowed = tr[-1].text.strip().lower().split()[2:] if tr else ["ssh", "telnet"]
        for proto, port in (("ssh", 22), ("telnet", 23)):
            if proto in allowed or "all" in allowed:
                out.append(Service(port=port, protocol="tcp", name=f"administration {proto.upper()}",
                                   origin="ios_vty"))
    return sorted(out, key=lambda s: (s.port, s.protocol))


class Explorer:
    def __init__(self, project: NetworkProject) -> None:
        self.project = project
        self.sim = Simulator(project)
        self.nodes = self.sim.nodes
        self.evals = 0
        self.truncated = False
        findings = analyze(project).findings
        self.findings: dict[str, list[str]] = {}
        for f in findings:
            if f.kind == "missing_data":
                continue
            for ref in f.affected:
                if ref.kind == "node":
                    self.findings.setdefault(ref.id, []).append(f"{f.rule_id} : {f.title}")

    def _best_step(self, a: str, b: str, services: list[Service]) -> AttackStep | None:
        best = None
        for svc in services:
            if self.evals >= MAX_FLOW_EVALS:
                self.truncated = True
                return best
            self.evals += 1
            res = self.sim.simulate(FlowQuery(source_node_id=a, target_node_id=b, protocol=svc.protocol,
                                              port=svc.port, max_paths=2))
            if res.verdict not in ("allowed", "unknown"):
                continue
            path = next(p for p in res.paths if p.verdict == res.verdict)
            step = self._step(a, b, svc, res.verdict, path)
            if best is None or (best.flow_verdict == "unknown" and step.flow_verdict == "allowed"):
                best = step
            if best.flow_verdict == "allowed":
                break
        return best

    def _step(self, a, b, svc, verdict, path) -> AttackStep:
        A, B = self.nodes[a], self.nodes[b]
        chokepoints = [r for r in path.nodes[1:-1] if self.nodes[r.id].device_type in FILTERING]
        what = f"{svc.protocol.upper()} {svc.port}"
        if chokepoints:
            names = ", ".join(r.label for r in chokepoints)
            mitigation = (f"Filtrer {what} de {A.name} vers {B.name} sur un équipement du chemin "
                          f"({names}), ou limiter les sources autorisées à ce service sur {B.name}.")
        else:
            mitigation = (f"Aucun équipement filtrant sur le chemin : isoler {B.name} (firewall, VLAN "
                          f"dédié et ACL) ou restreindre le service {what} aux seules sources nécessaires.")
        unknown = [d for d in path.decisions if d.verdict == "unknown"]
        hyp = (f"Hypothèse : si {A.name} était contrôlé, le modèle ne l'empêche pas de joindre le "
               f"service « {svc.name} » ({what}) de {B.name}")
        hyp += (". " if verdict == "allowed" else
                f", mais {len(unknown)} contrôle(s) ne peuvent pas être évalués. ")
        hyp += "Le contrôle de B par cette voie est supposé, non démontré."
        return AttackStep(source=self.sim.ctx.node_ref(A), target=self.sim.ctx.node_ref(B), service=svc,
                          flow_verdict=verdict, network_path=path.nodes, edge_ids=path.edge_ids,
                          controls=path.decisions, aggravating=self.findings.get(b, [])[:6],
                          hypothesis=hyp, mitigation=mitigation)

    def explore(self, q: AttackQuery) -> AttackPathReport:
        ctx = self.sim.ctx
        if q.entry_node_ids:
            entries = [n for n in q.entry_node_ids if n in self.nodes]
        else:
            entries = sorted(entry_points(ctx))
        if q.target_node_ids:
            targets = [n for n in q.target_node_ids if n in self.nodes and n not in entries]
        else:
            targets = sorted(n.id for n in self.project.nodes if ctx.is_sensitive(n) and n.id not in entries)
        refs = lambda ids: [ctx.node_ref(self.nodes[i]) for i in ids]  # noqa: E731
        if not entries or not targets:
            missing = []
            if not entries:
                missing.append("aucun point d'entrée (équipement « Internet », zone « non fiable » "
                               "avec CIDR, ou point d'entrée choisi)")
            if not targets:
                missing.append("aucune cible (base de données, criticité élevée ou critique, ou cible choisie)")
            return AttackPathReport(query=q, entries=refs(entries), targets=refs(targets), paths=[],
                                    status="missing_data", message="Exploration impossible : " + " ; ".join(missing) + ".",
                                    truncated=False, flow_evaluations=0)

        service_nodes = {n.id: s for n in self.project.nodes if n.id not in entries
                         and (s := services_of(n, self.sim))}
        # Graphe d'étapes construit par largeur depuis les points d'entrée.
        steps = nx.DiGraph()
        frontier, seen = list(entries), set(entries)
        for _depth in range(q.max_depth):
            nxt = []
            for a in frontier:
                for b, svcs in sorted(service_nodes.items()):
                    if b == a:
                        continue
                    step = self._best_step(a, b, svcs)
                    if step is None:
                        continue
                    steps.add_edge(a, b, step=step, weight=1 + (2 if step.flow_verdict == "unknown" else 0))
                    if b not in seen:  # une cible peut aussi servir d'étape vers une autre
                        seen.add(b)
                        nxt.append(b)
            frontier = nxt
            if not frontier or self.truncated:
                break

        candidates: list[tuple] = []
        for t in targets:
            for e in entries:
                if e in steps and t in steps:
                    try:
                        for nodes in islice(nx.shortest_simple_paths(steps, e, t, weight="weight"), q.max_paths):
                            if len(nodes) - 1 <= q.max_depth:
                                candidates.append((e, t, nodes))
                    except nx.NetworkXNoPath:
                        pass
        built = []
        for e, t, nodes in candidates:
            st = [steps[a][b]["step"] for a, b in zip(nodes, nodes[1:])]
            unknown = sum(s.flow_verdict == "unknown" for s in st)
            built.append((unknown, len(st), -sum(len(s.aggravating) for s in st), e, t, nodes, st))
        built.sort(key=lambda x: x[:3] + (x[3], x[4], tuple(x[5])))
        paths = []
        for rank, (unknown, n, _, e, t, nodes, st) in enumerate(built[: q.max_paths * max(1, len(targets))], 1):
            names = " → ".join(self.nodes[x].name for x in nodes)
            paths.append(AttackPath(
                id="AP-" + "-".join(nodes), rank=rank, entry=ctx.node_ref(self.nodes[e]),
                target=ctx.node_ref(self.nodes[t]), steps=st, unknown_steps=unknown,
                summary=f"{names} : {n} étape(s), dont {unknown} non tranchée(s)."))
        status = "paths_found" if paths else "no_path"
        msg = (f"{len(paths)} scénario(s) hypothétique(s) trouvé(s)." if paths else
               "Aucun scénario : depuis les points d'entrée, aucun service déclaré des cibles n'est "
               "joignable dans le modèle en au plus "
               f"{q.max_depth} étape(s).")
        if self.truncated:
            msg += f" Exploration interrompue après {MAX_FLOW_EVALS} évaluations de flux."
        return AttackPathReport(query=q, entries=refs(entries), targets=refs(targets), paths=paths,
                                status=status, message=msg, truncated=self.truncated,
                                flow_evaluations=self.evals)


def explore_attack_paths(project: NetworkProject, query: AttackQuery) -> AttackPathReport:
    return Explorer(project).explore(query)
