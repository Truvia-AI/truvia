import json
import re
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from support import assert_problem, golden

GENERATED_ID = re.compile(r"req_[0-9a-f]{32}")
LIMIT = 64 * 1024


def _analyze(client: TestClient, auth: dict[str, str], request: Any) -> Any:
    return client.post("/v1/analyze", json=request, headers=auth)


# --- request ids -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", ["req_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6c", "abc.DEF:1-2_3", "x" * 128]
)
def test_well_formed_request_id_is_echoed(client: TestClient, value: str) -> None:
    response = client.get("/health/live", headers={"X-Request-Id": value})
    assert response.headers["x-request-id"] == value


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param([], id="absent"),
        pytest.param([(b"X-Request-Id", b"")], id="empty"),
        pytest.param([(b"X-Request-Id", b"bad id!")], id="space"),
        pytest.param([(b"X-Request-Id", b"a/b")], id="slash"),
        pytest.param([(b"X-Request-Id", b"x" * 129)], id="too-long"),
        pytest.param([(b"X-Request-Id", b"caf\xe9")], id="non-ascii"),
    ],
)
def test_request_id_is_generated_otherwise(
    client: TestClient, headers: list[tuple[bytes, bytes]]
) -> None:
    first = client.get("/health/live", headers=headers).headers["x-request-id"]
    second = client.get("/health/live", headers=headers).headers["x-request-id"]
    assert GENERATED_ID.fullmatch(first)
    assert GENERATED_ID.fullmatch(second)
    assert first != second


def test_problems_carry_the_request_id(client: TestClient) -> None:
    response = client.get("/v1/detectors", headers={"X-Request-Id": "trace-401"})
    body = assert_problem(response, 401, "unauthenticated")
    assert body["request_id"] == "trace-401"
    generated = assert_problem(client.get("/nope"), 404, "not_found")["request_id"]
    assert GENERATED_ID.fullmatch(generated)


# --- 413 / 415 / 400 ---------------------------------------------------------------------


def test_body_over_64_kib_is_413(client: TestClient, auth: dict[str, str]) -> None:
    headers = {**auth, "Content-Type": "application/json"}
    body = b"{" + b" " * LIMIT + b"}"
    # Declared Content-Length over the limit: answered before the app runs.
    assert_problem(
        client.post("/v1/analyze", content=body, headers=headers), 413, "payload_too_large"
    )
    # Chunked upload (no Content-Length): answered while the body is read.
    chunked = client.post("/v1/analyze", content=iter([body[:10], body[10:]]), headers=headers)
    assert "content-length" not in chunked.request.headers
    assert_problem(chunked, 413, "payload_too_large")


def test_body_of_exactly_64_kib_is_read(client: TestClient, auth: dict[str, str]) -> None:
    request = json.dumps(golden("analyze-request.json")).encode()
    padded = request + b" " * (LIMIT - len(request))
    assert len(padded) == LIMIT
    headers = {**auth, "Content-Type": "application/json"}
    for content in (padded, iter([padded[:100], padded[100:]])):
        response = client.post("/v1/analyze", content=content, headers=headers)
        assert_problem(response, 404, "detector_not_found")


@pytest.mark.parametrize(
    ("path", "authorization"),
    [
        pytest.param("/v1/analyze", None, id="no-token"),
        pytest.param("/v1/analyze", "Bearer wrong-token-0123456789abcdefghijklmnop", id="wrong"),
        pytest.param("/v1/nope", None, id="unknown-path"),
    ],
)
def test_authentication_runs_before_the_body_limit(
    client: TestClient, path: str, authorization: str | None
) -> None:
    # Middleware order: request id, /v1 authentication, then body limit. A declared length
    # over the limit still gets the contract's 401 when the token is missing or wrong.
    headers = {"Content-Type": "application/json"}
    if authorization is not None:
        headers["Authorization"] = authorization
    response = client.post(path, content=b" " * (LIMIT + 1), headers=headers)
    assert "content-length" in response.request.headers
    assert_problem(response, 401, "unauthenticated")
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "content_type",
    [None, "text/plain", "application/xml", "application/jsonx", "multipart/form-data"],
)
def test_non_json_body_is_415(
    client: TestClient, auth: dict[str, str], content_type: str | None
) -> None:
    headers = auth if content_type is None else {**auth, "Content-Type": content_type}
    content = json.dumps(golden("analyze-request.json")).encode()
    response = client.post("/v1/analyze", content=content, headers=headers)
    assert_problem(response, 415, "unsupported_media_type")


def test_json_media_type_parameters_are_accepted(client: TestClient, auth: dict[str, str]) -> None:
    content = json.dumps(golden("analyze-request.json")).encode()
    headers = {**auth, "Content-Type": "Application/JSON; charset=utf-8"}
    response = client.post("/v1/analyze", content=content, headers=headers)
    assert_problem(response, 404, "detector_not_found")


@pytest.mark.parametrize(
    "content", [b'{"detector": ', b"", b"{'detector': 1}", b'{"a": 1} trailing', b"\xff\xfe"]
)
def test_malformed_json_is_400(client: TestClient, auth: dict[str, str], content: bytes) -> None:
    headers = {**auth, "Content-Type": "application/json"}
    response = client.post("/v1/analyze", content=content, headers=headers)
    body = assert_problem(response, 400, "invalid_request")
    assert "errors" not in body


# --- 422 ---------------------------------------------------------------------------------


def test_validation_problem_lists_fields_without_echoing_values(
    client: TestClient, auth: dict[str, str]
) -> None:
    request = golden("analyze-request.json")
    request["detector"] = "Face Liveness!"
    request["correlation_id"] = "PERSONAL-DATA-" * 10
    evidence = request["inputs"][0]
    evidence["kind"] = "hologram-of-jane"
    evidence["role"] = "selfie of jane doe"
    evidence["uri"] = "evidence://ten_tenant-secret/evd_1"
    evidence["sha256"] = "SECRET-NOT-HEX"
    evidence["size_bytes"] = "182044"
    response = _analyze(client, auth, request)

    body = assert_problem(response, 422, "validation_failed")
    assert {(error["field"], error["code"]) for error in body["errors"]} == {
        ("detector", "string_pattern_mismatch"),
        ("correlation_id", "string_too_long"),
        ("inputs[0].kind", "enum"),
        ("inputs[0].role", "string_pattern_mismatch"),
        ("inputs[0].uri", "string_pattern_mismatch"),
        ("inputs[0].sha256", "string_pattern_mismatch"),
        ("inputs[0].size_bytes", "int_type"),
    }
    assert all(error["message"] for error in body["errors"])
    for submitted in (
        "Face Liveness",
        "PERSONAL-DATA",
        "jane",
        "tenant-secret",
        "SECRET",
        "182044",
    ):
        assert submitted not in response.text


@pytest.mark.parametrize(
    ("change", "field", "code"),
    [
        (lambda r: r.pop("detector"), "detector", "missing"),
        (lambda r: r.update(correlation_id=""), "correlation_id", "string_too_short"),
        (lambda r: r.update(inputs=[]), "inputs", "too_short"),
        (lambda r: r.update(inputs=r["inputs"] * 17), "inputs", "too_long"),
        (
            lambda r: r["inputs"][0].update(size_bytes=-1),
            "inputs[0].size_bytes",
            "greater_than_equal",
        ),
        (lambda r: r["inputs"][0].update(size_bytes=1.0), "inputs[0].size_bytes", "int_type"),
        (
            lambda r: r["inputs"][0].update(content_type="x" * 129),
            "inputs[0].content_type",
            "string_too_long",
        ),
        (lambda r: r["inputs"][0].update(role="r" * 65), "inputs[0].role", "string_too_long"),
        (lambda r: r.update(options=[]), "options", "dict_type"),
        (lambda r: r.update(options={"k": "v" * 4096}), "options", "options_too_large"),
    ],
)
def test_validation_failures(
    client: TestClient, auth: dict[str, str], change: Any, field: str, code: str
) -> None:
    request = golden("analyze-request.json")
    change(request)
    body = assert_problem(_analyze(client, auth, request), 422, "validation_failed")
    assert [(error["field"], error["code"]) for error in body["errors"]] == [(field, code)]


def test_body_that_is_not_an_object_is_422(client: TestClient, auth: dict[str, str]) -> None:
    body = assert_problem(
        _analyze(client, auth, [golden("analyze-request.json")]), 422, "validation_failed"
    )
    assert body["errors"] == [
        {"field": "", "code": "model_type", "message": "Input should be an object"}
    ]


# --- 404 / 405 / 500 ---------------------------------------------------------------------


def test_unknown_route_is_404(client: TestClient, auth: dict[str, str]) -> None:
    assert_problem(client.get("/nope"), 404, "not_found")
    assert_problem(client.get("/health/live/"), 404, "not_found")  # no slash redirects
    assert_problem(client.get("/v1/detectors/", headers=auth), 404, "not_found")


@pytest.mark.parametrize(
    ("method", "path", "allow"),
    [
        ("DELETE", "/v1/detectors", "GET"),
        ("GET", "/v1/analyze", "POST"),
        ("POST", "/health/live", "GET"),
    ],
)
def test_wrong_method_is_405(
    client: TestClient, auth: dict[str, str], method: str, path: str, allow: str
) -> None:
    response = client.request(method, path, headers=auth)
    assert_problem(response, 405, "method_not_allowed")
    assert response.headers["allow"] == allow


def test_unhandled_exception_is_a_generic_500(app: FastAPI) -> None:
    @app.get("/boom")
    async def boom() -> None:
        msg = "internal detail: /srv/models/secret.onnx"
        raise RuntimeError(msg)

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/boom", headers={"X-Request-Id": "trace-500"})
    body = assert_problem(response, 500, "internal_error")
    assert body["request_id"] == "trace-500"
    assert body["detail"] == "An unexpected error occurred."
    assert "RuntimeError" not in response.text
    assert "secret.onnx" not in response.text
