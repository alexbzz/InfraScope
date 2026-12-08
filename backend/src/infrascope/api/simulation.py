"""Simulations sur le modèle (aucune action réseau). Le projet envoyé n'est jamais enregistré."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict

from infrascope.model import NetworkProject
from infrascope.simulation.attack import AttackPathReport, AttackQuery, explore_attack_paths
from infrascope.simulation.paths import FlowQuery, FlowSimulation, SimulationError, simulate_flow

router = APIRouter(prefix="/api/simulation", tags=["simulation"])


class FlowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project: NetworkProject
    query: FlowQuery


class AttackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project: NetworkProject
    query: AttackQuery = AttackQuery()


@router.post("/flow", response_model=FlowSimulation)
async def flow(req: FlowRequest):
    try:
        return await run_in_threadpool(simulate_flow, req.project, req.query)
    except SimulationError as exc:
        raise HTTPException(422, str(exc)) from None


@router.post("/attack-paths", response_model=AttackPathReport)
async def attack_paths(req: AttackRequest):
    return await run_in_threadpool(explore_attack_paths, req.project, req.query)
