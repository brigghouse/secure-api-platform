"""Write the OpenAPI contract to openapi.json: `python -m app.openapi`.

The file is committed; tests/test_openapi.py fails if the code and the file disagree,
so every API change shows up as a reviewed diff.
"""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path

from .config import Settings
from .main import create_app

SPEC_PATH = Path(__file__).resolve().parent.parent / "openapi.json"


def build_spec() -> dict:
    # Building the spec does not touch the database; the settings only need to be valid.
    return create_app(Settings(secret_key=secrets.token_hex(32))).openapi()


def render(spec: dict) -> str:
    return json.dumps(spec, indent=2) + "\n"


if __name__ == "__main__":
    SPEC_PATH.write_text(render(build_spec()))
    sys.stdout.write(f"wrote {SPEC_PATH.name}\n")
