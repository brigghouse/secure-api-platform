"""The committed openapi.json is the API contract that the fuzzing and DAST jobs use."""

import json

from app.openapi import SPEC_PATH, build_spec, render


def test_committed_openapi_spec_matches_the_code():
    assert json.loads(SPEC_PATH.read_text()) == build_spec(), "API changed: run `python -m app.openapi` and commit openapi.json"


def test_spec_documents_auth_errors_and_hides_metrics():
    spec = build_spec()
    assert "/metrics" not in spec["paths"]
    assert "401" in spec["paths"]["/incidents"]["get"]["responses"]
    assert "429" in spec["paths"]["/auth/token"]["post"]["responses"]
    assert render(spec).endswith("}\n")
