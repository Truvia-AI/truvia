"""What the service writes to its logs: the rendered lines, not just the event dicts."""

import io
import json
import logging
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import ANY

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import TypeAdapter, ValidationError

from fakes import FakeDetector, registry_with
from support import TOKEN, golden
from truvia_inference.app import create_app
from truvia_inference.logs import configure_logging
from truvia_inference.settings import LogFormat, LogLevel, Settings


@pytest.fixture
def logs() -> Iterator[io.StringIO]:
    """Captures the service's rendered JSON lines. Call after create_app, which configures
    logging to stdout."""
    buffer = io.StringIO()
    yield buffer
    configure_logging(LogLevel.INFO, LogFormat.JSON)


def _capture(
    buffer: io.StringIO, fmt: LogFormat = LogFormat.JSON, level: LogLevel = LogLevel.INFO
) -> None:
    configure_logging(level, fmt, stream=buffer)


def _lines(buffer: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in buffer.getvalue().splitlines()]


def test_access_log_has_only_the_allowed_fields(
    settings: Settings, auth: dict[str, str], logs: io.StringIO
) -> None:
    app = create_app(settings, registry=registry_with(FakeDetector()))
    _capture(logs)
    with TestClient(app) as client:
        client.post(
            "/v1/analyze?api_key=leaked-in-query",
            json=golden("analyze-request.json"),
            headers={**auth, "X-Request-Id": "trace-1", "User-Agent": "agent-007"},
        )

    access = [line for line in _lines(logs) if line["event"] == "http.request"]
    assert access == [
        {
            "event": "http.request",
            "request_id": "trace-1",
            "method": "POST",
            "route": "/v1/analyze",
            "status": 200,
            "duration_ms": ANY,
            "level": "info",
            "logger": "truvia_inference.access",
            "timestamp": ANY,
        }
    ]
    text = logs.getvalue()
    for forbidden in (TOKEN, "leaked-in-query", "agent-007", "evidence://", "9f86d081", "chk_"):
        assert forbidden not in text


def test_access_log_never_has_raw_paths(client: TestClient, logs: io.StringIO) -> None:
    _capture(logs)
    client.get("/v1/evidence/evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d")  # 401 before routing
    client.get("/evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d")  # 404: no route
    access = [line for line in _lines(logs) if line["event"] == "http.request"]
    assert [(line["status"], line["route"]) for line in access] == [(401, None), (404, None)]
    assert "evd_" not in logs.getvalue()


def test_validation_failures_are_not_logged(
    client: TestClient, auth: dict[str, str], logs: io.StringIO
) -> None:
    _capture(logs)
    request = golden("analyze-request.json")
    request["inputs"][0]["sha256"] = "PERSONAL-VALUE"
    response = client.post("/v1/analyze", json=request, headers=auth)
    assert response.status_code == 422
    assert "PERSONAL-VALUE" not in logs.getvalue()


@pytest.mark.parametrize("fmt", [LogFormat.JSON, LogFormat.PRETTY])
def test_tracebacks_are_logged_without_locals(
    app: FastAPI, logs: io.StringIO, fmt: LogFormat
) -> None:
    @app.get("/boom")
    async def boom() -> None:
        local_secret = "hunter2-in-a-local"
        msg = f"failed after reading {len(local_secret)} bytes"
        raise RuntimeError(msg)

    _capture(logs, fmt)
    with TestClient(app, raise_server_exceptions=False) as client:
        client.get("/boom", headers={"X-Request-Id": "trace-500"})

    text = logs.getvalue()
    assert "hunter2" not in text
    assert "RuntimeError" in text
    assert "\x1b[" not in text  # no ANSI colors when not writing to a terminal
    if fmt is LogFormat.JSON:
        [error] = [line for line in _lines(logs) if line["level"] == "error"]
        assert error["event"] == "unhandled_exception"
        assert error["request_id"] == "trace-500"
        assert error["exception"][0]["exc_type"] == "RuntimeError"
        assert all("locals" not in frame for frame in error["exception"][0]["frames"])


def test_level_filters_records(client: TestClient, logs: io.StringIO) -> None:
    _capture(logs, level=LogLevel.WARNING)
    client.get("/health/live")
    logging.getLogger("uvicorn.error").info("server started")
    assert logs.getvalue() == ""


def test_uvicorn_logs_share_our_format_without_its_access_log(logs: io.StringIO) -> None:
    _capture(logs)
    logging.getLogger("uvicorn.error").info("Uvicorn running on http://0.0.0.0:8000")
    logging.getLogger("uvicorn.access").info('10.0.0.1:5000 - "GET /x HTTP/1.1" 200')
    # Already logged with its request id by the 500 handler.
    logging.getLogger("uvicorn.error").error("Exception in ASGI application\n")
    lines = _lines(logs)
    assert [(line["logger"], line["event"]) for line in lines] == [
        ("uvicorn.error", "Uvicorn running on http://0.0.0.0:8000")
    ]


EVIDENCE_URI = "evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d"


def _crash() -> Exception:
    return RuntimeError(f"model crashed on {EVIDENCE_URI}")


def _chained() -> Exception:
    try:
        try:
            raise OSError(f"cannot open /tmp/{EVIDENCE_URI[11:]}.jpg")
        except OSError as cause:
            msg = "decode crashed"
            raise RuntimeError(msg) from cause
    except RuntimeError as exc:
        return exc


def _implicitly_chained() -> Exception:
    try:
        try:
            raise KeyError(EVIDENCE_URI)
        except KeyError:
            msg = "lookup crashed"
            raise ValueError(msg)  # noqa: B904 - the implicit __context__ is the point
    except ValueError as exc:
        return exc


def _pydantic() -> Exception:
    try:
        TypeAdapter(int).validate_python(EVIDENCE_URI)
    except ValidationError as exc:
        return exc
    raise AssertionError


def _with_notes() -> Exception:
    exc = RuntimeError("crashed")
    exc.add_note(f"while reading {EVIDENCE_URI}")
    return exc


def _group() -> Exception:
    return ExceptionGroup("crashed in parallel", [ValueError(EVIDENCE_URI), _with_notes()])


@pytest.mark.parametrize("fmt", [LogFormat.JSON, LogFormat.PRETTY])
@pytest.mark.parametrize(
    ("make_error", "type_names"),
    [
        pytest.param(_crash, ["RuntimeError"], id="message"),
        pytest.param(_chained, ["RuntimeError", "OSError"], id="explicit-cause"),
        pytest.param(_implicitly_chained, ["ValueError", "KeyError"], id="implicit-context"),
        pytest.param(_pydantic, ["ValidationError"], id="pydantic"),
        pytest.param(_with_notes, ["RuntimeError"], id="notes"),
        pytest.param(_group, ["ExceptionGroup", "ValueError", "RuntimeError"], id="group"),
    ],
)
def test_unhandled_exceptions_log_type_names_and_frames_only(
    settings: Settings,
    auth: dict[str, str],
    logs: io.StringIO,
    fmt: LogFormat,
    make_error: Callable[[], Exception],
    type_names: list[str],
) -> None:
    app = create_app(settings, registry=registry_with(FakeDetector(error=make_error())))
    _capture(logs, fmt)
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.post(
            "/v1/analyze",
            json=golden("analyze-request.json"),
            headers={**auth, "X-Request-Id": "trace-500"},
        )
    assert response.status_code == 500

    text = logs.getvalue()
    for forbidden in ("evidence://", "evd_", "crashed", "input_value", "while reading"):
        assert forbidden not in text, forbidden
    for name in type_names:
        assert name in text, name
    # The frames survive: the detector raised in tests/fakes.py, in FakeDetector.analyze.
    assert "fakes.py" in text
    assert "analyze" in text
    if fmt is LogFormat.JSON:
        [error] = [line for line in _lines(logs) if line["level"] == "error"]
        assert error["event"] == "unhandled_exception"
        assert error["request_id"] == "trace-500"
        assert [entry["exc_type"] for entry in error["exception"]] == type_names[:1] + (
            [] if make_error is _group else type_names[1:]
        )
        frames = error["exception"][0]["frames"]
        assert frames
        assert {"filename", "lineno", "name"} <= frames[-1].keys()
        assert all("locals" not in frame for frame in frames)
    else:
        assert "unhandled_exception" in text
        assert "trace-500" in text
