from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..context import AnalysisContext
from ..models import Finding, FindingKind, RuleInfo


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    kind: FindingKind
    summary: str
    run: Callable[[AnalysisContext], Iterable[Finding]]

    @property
    def info(self) -> RuleInfo:
        return RuleInfo(id=self.id, title=self.title, kind=self.kind, summary=self.summary)
