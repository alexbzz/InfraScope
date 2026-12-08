"""Import de sources externes : renvoie un APERÇU, jamais enregistré automatiquement.

Le client affiche l'aperçu et ses signalements ; l'utilisateur corrige puis enregistre
via POST /api/projects.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from infrascope.importers.base import ImportResult, UnsupportedFormatError
from infrascope.importers.pkt.importer import PktImporter

from .uploads import read_limited

router = APIRouter(prefix="/api/imports", tags=["imports"])


class ImporterInfo(BaseModel):
    format_id: str
    label: str
    extensions: list[str]
    status: str
    validated_versions: str


IMPORTERS = {"pkt": PktImporter()}
INFOS = [ImporterInfo(format_id="pkt", label="Cisco Packet Tracer", extensions=[".pkt", ".pka"],
                      status="lecture seule", validated_versions="Packet Tracer 4.1 à 9.0")]


@router.get("", response_model=list[ImporterInfo])
def list_importers():
    return INFOS


@router.post("/{format_id}", response_model=ImportResult)
async def preview_import(format_id: str, file: UploadFile, request: Request):
    importer = IMPORTERS.get(format_id)
    if importer is None:
        raise HTTPException(404, f"format d'import inconnu : {format_id}")
    data = await read_limited(file, request.app.state.settings.max_upload_bytes)
    filename = (file.filename or "fichier").replace("\\", "/").rsplit("/", 1)[-1][:255]
    try:
        # Décodage coûteux en CPU : hors de la boucle d'événements.
        return await run_in_threadpool(importer.parse, data, filename)
    except UnsupportedFormatError as exc:
        raise HTTPException(422, str(exc))
