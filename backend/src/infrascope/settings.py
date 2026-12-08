import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    db_path: Path
    max_upload_bytes: int

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=Path(os.environ.get("INFRASCOPE_DB", "data/infrascope.db")),
            max_upload_bytes=int(os.environ.get("INFRASCOPE_MAX_UPLOAD_MB", "50")) * 1024 * 1024,
        )
