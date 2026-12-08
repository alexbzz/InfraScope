"""Application FastAPI InfraScope. Lancement : uvicorn --factory infrascope.main:create_app"""

from __future__ import annotations

from fastapi import FastAPI

from infrascope import __version__
from infrascope.api import analysis, imports, projects, simulation
from infrascope.settings import Settings
from infrascope.storage.sqlite import ProjectStore


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="InfraScope", version=__version__,
                  description="Cartographie et analyse de sécurité d'infrastructures "
                              "réseau (modèle simulé, aucune action sur un réseau réel).")
    app.state.settings = settings
    app.state.store = ProjectStore(settings.db_path)

    @app.get("/api/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    app.include_router(projects.router)
    app.include_router(imports.router)
    app.include_router(analysis.router)
    app.include_router(simulation.router)
    return app
