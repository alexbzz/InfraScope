"""Contrat commun à tous les importeurs : source -> ImportResult (brouillon non enregistré)."""

from __future__ import annotations

from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict

from infrascope.model import NetworkProject


class ImportIssue(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: Literal["info", "warning", "error"]
    code: str                      # identifiant stable, ex. "pkt.link.unresolved_endpoint"
    message: str
    locator: str | None = None     # où regarder dans la source
    element_id: str | None = None  # nœud, interface ou lien InfraScope concerné


class ImportResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format_id: str
    project: NetworkProject
    issues: list[ImportIssue] = []
    stats: dict[str, int] = {}


class UnsupportedFormatError(ValueError):
    """La source n'est pas dans un format (ou une version) pris en charge."""


class Importer(Protocol):
    format_id: str

    def parse(self, data: bytes, filename: str) -> ImportResult: ...
