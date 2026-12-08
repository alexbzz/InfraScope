"""Routes de gestion des projets : CRUD, export et import JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ValidationError

from infrascope.report import build_report, render_html, render_markdown
from infrascope.model import NetworkProject
from infrascope.storage.sqlite import ProjectExistsError, ProjectNotFoundError, ProjectSummary

from .uploads import read_limited

router = APIRouter(prefix="/api/projects", tags=["projects"])

EXPORT_FORMAT = "infrascope-project"


class ProjectExport(BaseModel):
    format: Literal["infrascope-project"] = EXPORT_FORMAT
    format_version: Literal[1] = 1
    exported_at: datetime
    project: NetworkProject


def _store(request: Request):
    return request.app.state.store


def _not_found(project_id: str) -> HTTPException:
    return HTTPException(404, f"projet introuvable : {project_id}")


@router.get("", response_model=list[ProjectSummary])
def list_projects(request: Request):
    return _store(request).list()


@router.post("", response_model=NetworkProject, status_code=201)
def create_project(project: NetworkProject, request: Request):
    try:
        return _store(request).create(project)
    except ProjectExistsError:
        raise HTTPException(409, f"un projet avec l'identifiant {project.id} existe déjà")


@router.get("/{project_id}", response_model=NetworkProject)
def get_project(project_id: str, request: Request):
    try:
        return _store(request).get(project_id)
    except ProjectNotFoundError:
        raise _not_found(project_id)


@router.put("/{project_id}", response_model=NetworkProject)
def update_project(project_id: str, project: NetworkProject, request: Request):
    if project.id != project_id:
        raise HTTPException(422, "l'identifiant du corps ne correspond pas à l'URL")
    try:
        return _store(request).update(project)
    except ProjectNotFoundError:
        raise _not_found(project_id)


@router.delete("/{project_id}", status_code=204)
def delete_project(project_id: str, request: Request):
    try:
        _store(request).delete(project_id)
    except ProjectNotFoundError:
        raise _not_found(project_id)


@router.get("/{project_id}/export", response_class=Response,
            responses={200: {"content": {"application/json": {}}}})
def export_project(project_id: str, request: Request):
    try:
        project = _store(request).get(project_id)
    except ProjectNotFoundError:
        raise _not_found(project_id)
    doc = ProjectExport(exported_at=datetime.now(timezone.utc), project=project)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in project.name)[:80]
    return Response(doc.model_dump_json(indent=2), media_type="application/json",
                    headers={"Content-Disposition":
                             f'attachment; filename="{safe_name or "projet"}.infrascope.json"'})


REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"


@router.get("/{project_id}/report", response_class=Response,
            responses={200: {"content": {"text/html": {}, "text/markdown": {}}}})
def project_report(project_id: str, request: Request, format: Literal["html", "markdown"] = "html",
                   download: bool = False):
    """Rapport de la version ENREGISTRÉE du projet. Aucun script : CSP stricte."""
    try:
        project = _store(request).get(project_id)
    except ProjectNotFoundError:
        raise _not_found(project_id)
    data = build_report(project)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in project.name)[:80] or "projet"
    if format == "markdown":
        body, media, ext = render_markdown(data), "text/markdown; charset=utf-8", "md"
    else:
        body, media, ext = render_html(data), "text/html; charset=utf-8", "html"
    headers = {"Content-Security-Policy": REPORT_CSP, "X-Content-Type-Options": "nosniff",
               "Referrer-Policy": "no-referrer"}
    if download or format == "markdown":
        headers["Content-Disposition"] = f'attachment; filename="rapport-{safe_name}.{ext}"'
    return Response(body, media_type=media, headers=headers)


@router.post("/import", response_model=NetworkProject, status_code=201)
async def import_project(file: UploadFile, request: Request, as_copy: bool = False):
    data = await read_limited(file, request.app.state.settings.max_upload_bytes)
    try:
        raw = json.loads(data)
        doc = ProjectExport.model_validate(raw)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(422, f"fichier de projet InfraScope invalide : {exc}"[:2000])
    project = doc.project
    if as_copy:
        project = project.model_copy(update={"id": str(uuid4())})
    try:
        return _store(request).create(project)
    except ProjectExistsError:
        raise HTTPException(409, "ce projet existe déjà ; réimporter avec as_copy=true")
