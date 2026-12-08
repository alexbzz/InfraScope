"""Stockage local des projets dans SQLite.

Chaque projet est stocké sous forme de JSON validé (NetworkProject), avec quelques
colonnes de résumé pour les listes. Aucune donnée ne quitte la machine.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel

from infrascope.model import NetworkProject

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    node_count  INTEGER NOT NULL,
    edge_count  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    data        TEXT NOT NULL
);
"""


class ProjectSummary(BaseModel):
    id: str
    name: str
    node_count: int
    edge_count: int
    created_at: datetime
    updated_at: datetime


class ProjectNotFoundError(KeyError):
    pass


class ProjectExistsError(ValueError):
    pass


class ProjectStore:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        return db

    def list(self) -> list[ProjectSummary]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT id, name, node_count, edge_count, created_at, updated_at "
                "FROM projects ORDER BY updated_at DESC").fetchall()
        return [ProjectSummary(**dict(r)) for r in rows]

    def get(self, project_id: str) -> NetworkProject:
        with closing(self._connect()) as db:
            row = db.execute("SELECT data FROM projects WHERE id = ?", (project_id,)).fetchone()
        if row is None:
            raise ProjectNotFoundError(project_id)
        return NetworkProject.model_validate_json(row["data"])

    def create(self, project: NetworkProject) -> NetworkProject:
        now = datetime.now(timezone.utc)
        project = project.model_copy(update={"created_at": now, "updated_at": now})
        try:
            with closing(self._connect()) as db, db:
                db.execute("INSERT INTO projects VALUES (?, ?, ?, ?, ?, ?, ?)",
                           self._row(project))
        except sqlite3.IntegrityError as exc:
            raise ProjectExistsError(project.id) from exc
        return project

    def update(self, project: NetworkProject) -> NetworkProject:
        current = self.get(project.id)
        project = project.model_copy(update={"created_at": current.created_at,
                                             "updated_at": datetime.now(timezone.utc)})
        with closing(self._connect()) as db, db:
            db.execute("UPDATE projects SET name=?, node_count=?, edge_count=?, created_at=?, "
                       "updated_at=?, data=? WHERE id=?", (*self._row(project)[1:], project.id))
        return project

    def delete(self, project_id: str) -> None:
        with closing(self._connect()) as db, db:
            cur = db.execute("DELETE FROM projects WHERE id = ?", (project_id,))
        if cur.rowcount == 0:
            raise ProjectNotFoundError(project_id)

    @staticmethod
    def _row(p: NetworkProject) -> tuple:
        return (p.id, p.name, len(p.nodes), len(p.edges), p.created_at.isoformat(),
                p.updated_at.isoformat(), p.model_dump_json())
