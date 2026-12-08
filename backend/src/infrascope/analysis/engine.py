"""Moteur d'analyse : exécute les règles sur un projet, sans jamais le modifier."""

from __future__ import annotations

from datetime import datetime, timezone

from infrascope.model import NetworkProject

from .context import AnalysisContext
from .models import KIND_ORDER, SEVERITY_ORDER, AnalysisReport, Finding, RuleError
from .rules import data, exposure, firewall, ios, services, topology
from .rules.base import Rule

ENGINE_VERSION = "0.1.0"
RULES: list[Rule] = [*ios.RULES, *firewall.RULES, *services.RULES, *topology.RULES,
                     *exposure.RULES, *data.RULES]

DISCLAIMER = ("Analyse déterministe du modèle déclaré ou importé. Les résultats décrivent des "
              "configurations suspectes et des risques potentiels dans ce modèle ; ils ne "
              "constituent ni une preuve de vulnérabilité ni un test du réseau réel.")


def _sort_key(f: Finding):
    return (-SEVERITY_ORDER.index(f.severity), KIND_ORDER.index(f.kind), f.rule_id, f.id)


def analyze(project: NetworkProject, now: datetime | None = None) -> AnalysisReport:
    ctx = AnalysisContext(project.model_copy(deep=True))
    findings: dict[str, Finding] = {}
    errors: list[RuleError] = []
    for rule in RULES:
        try:
            for f in rule.run(ctx):
                findings.setdefault(f.id, f)
        except Exception as exc:  # une règle défaillante ne doit pas masquer les autres
            errors.append(RuleError(rule_id=rule.id, message=f"{type(exc).__name__}: {exc}"))
    ordered = sorted(findings.values(), key=_sort_key)
    return AnalysisReport(
        engine_version=ENGINE_VERSION, project_id=project.id,
        generated_at=now or datetime.now(timezone.utc),
        rules=[r.info for r in RULES], findings=ordered,
        counts_by_severity={s: sum(f.severity == s for f in ordered) for s in SEVERITY_ORDER},
        counts_by_kind={k: sum(f.kind == k for f in ordered) for k in KIND_ORDER},
        errors=errors, disclaimer=DISCLAIMER,
    )
