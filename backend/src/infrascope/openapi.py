"""Écrit le schéma OpenAPI (pour générer le client TypeScript) : python -m infrascope.openapi"""
import json
import sys
import tempfile
from pathlib import Path

from infrascope.main import create_app
from infrascope.settings import Settings

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(Settings(db_path=Path(tmp) / "schema.db", max_upload_bytes=1))
        out = json.dumps(app.openapi(), indent=2, ensure_ascii=False)
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if target:
        target.write_text(out + "\n")
    else:
        print(out)
