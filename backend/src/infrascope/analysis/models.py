"""Résultats du moteur d'analyse. Un résultat ne décrit jamais une compromission réelle."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from infrascope.model import Provenance

Severity = Literal["info", "low", "medium", "high", "critical"]
FindingKind = Literal["confirmed", "suspicious_config", "potential_risk", "missing_data"]

SEVERITY_ORDER: list[Severity] = ["info", "low", "medium", "high", "critical"]
KIND_ORDER: list[FindingKind] = ["confirmed", "suspicious_config", "potential_risk", "missing_data"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ElementRef(_Model):
    kind: Literal["project", "node", "interface", "edge"]
    id: str
    label: str


class Evidence(_Model):
    """Donnée du modèle sur laquelle repose le raisonnement, avec sa provenance."""
    element: ElementRef | None = None
    field: str
    value: str
    source: Provenance | None = None


class Finding(_Model):
    id: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    kind: FindingKind
    affected: list[ElementRef]
    evidence: list[Evidence]
    reasoning: str
    recommendation: str
    limitations: str


class RuleInfo(_Model):
    id: str
    title: str
    kind: FindingKind
    summary: str


class RuleError(_Model):
    rule_id: str
    message: str


class AnalysisReport(_Model):
    engine_version: str
    project_id: str | None
    generated_at: datetime
    rules: list[RuleInfo]
    findings: list[Finding]
    counts_by_severity: dict[str, int]
    counts_by_kind: dict[str, int]
    errors: list[RuleError] = []
    disclaimer: str


def finding_id(rule_id: str, *parts: str) -> str:
    """Identifiant stable : même projet, même résultat -> même identifiant."""
    digest = hashlib.sha1("\x1f".join((rule_id, *parts)).encode()).hexdigest()[:12]
    return f"{rule_id}:{digest}"


def raise_severity(sev: Severity, steps: int = 1) -> Severity:
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(sev) + steps, len(SEVERITY_ORDER) - 1)]
