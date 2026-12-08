"""Analyse de sécurité d'un projet. Lecture seule : le projet n'est ni modifié ni enregistré."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.concurrency import run_in_threadpool

from infrascope.analysis import AnalysisReport, analyze
from infrascope.analysis.models import RuleInfo
from infrascope.analysis.engine import RULES
from infrascope.model import NetworkProject

router = APIRouter(prefix="/api/analysis", tags=["analysis"])


@router.get("/rules", response_model=list[RuleInfo])
def list_rules():
    return [r.info for r in RULES]


@router.post("", response_model=AnalysisReport)
async def analyze_project(project: NetworkProject):
    """Analyse le projet envoyé (enregistré ou non), pour permettre les comparaisons avant/après."""
    return await run_in_threadpool(analyze, project)
