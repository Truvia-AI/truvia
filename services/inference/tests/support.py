"""Shared test helpers (importable because the pytest config sets pythonpath = ["tests"])."""

import json
from pathlib import Path
from typing import Any

import httpx2

from truvia_inference.problems import PROBLEM_JSON

TOKEN = "test-token-0123456789abcdefghijklmnopqrstuvwxyz"
# The golden fixtures have one home, shared with the Core's test suite.
EXAMPLES = Path(__file__).resolve().parents[3] / "contracts" / "inference" / "v1" / "examples"


def golden(name: str) -> Any:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def assert_problem(response: httpx2.Response, status: int, code: str) -> dict[str, Any]:
    """Check the problem+json shape shared by every error; return the body."""
    assert response.status_code == status
    assert response.headers["content-type"] == PROBLEM_JSON
    body: dict[str, Any] = response.json()
    assert body["type"] == f"urn:truvia:problem:{code}"
    assert body["status"] == status
    assert body["code"] == code
    assert body["title"]
    assert body["detail"]
    assert body["request_id"] == response.headers["x-request-id"]
    return body
