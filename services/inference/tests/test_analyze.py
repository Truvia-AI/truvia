import io
import logging
from collections.abc import Iterator
from typing import cast

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from fakes import FakeDetector, registry_with
from support import EXAMPLES, assert_problem, golden
from truvia_inference.app import create_app
from truvia_inference.contracts import v1
from truvia_inference.detectors import DetectorRegistry, DetectorResult
from truvia_inference.logs import configure_logging
from truvia_inference.settings import LogFormat, LogLevel, Settings


@pytest.fixture
def fake() -> FakeDetector:
    return FakeDetector()


@pytest.fixture
def fake_client(settings: Settings, fake: FakeDetector) -> Iterator[TestClient]:
    app = create_app(settings, registry=registry_with(fake))
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client


def _parsed(name: str) -> v1.AnalyzeRequest:
    return v1.AnalyzeRequest.model_validate_json((EXAMPLES / name).read_bytes())


# --- GET /v1/detectors -------------------------------------------------------------------


def test_no_detectors_by_default(client: TestClient, auth: dict[str, str]) -> None:
    response = client.get("/v1/detectors", headers=auth)
    assert response.status_code == 200
    assert response.json() == golden("detector-list-empty.json")


def test_registered_detectors_are_listed(fake_client: TestClient, auth: dict[str, str]) -> None:
    response = fake_client.get("/v1/detectors", headers=auth)
    assert response.json() == golden("detector-list.json")


def test_listed_status_is_read_live(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str]
) -> None:
    fake.status = v1.DetectorStatus.LOADING
    response = fake_client.get("/v1/detectors", headers=auth)
    assert response.json()["detectors"][0]["status"] == "loading"


# --- POST /v1/analyze --------------------------------------------------------------------


def test_unknown_detector_is_404_matching_the_golden_problem(
    client: TestClient, auth: dict[str, str]
) -> None:
    expected = golden("problem-detector-not-found.json")
    response = client.post(
        "/v1/analyze",
        json=golden("analyze-request.json"),
        headers={**auth, "X-Request-Id": expected["request_id"]},
    )
    assert_problem(response, 404, "detector_not_found")
    assert response.json() == expected


def test_analyze_calls_the_detector_and_answers_the_contract(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str]
) -> None:
    response = fake_client.post("/v1/analyze", json=golden("analyze-request.json"), headers=auth)

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    body = response.json()
    duration_ms = body.pop("duration_ms")
    assert isinstance(duration_ms, int)
    assert duration_ms >= 0
    expected = golden("analyze-response.json")
    del expected["duration_ms"]
    assert body == expected
    assert fake.received == [_parsed("analyze-request.json")]


def test_correlation_id_and_detector_identity_are_echoed(
    settings: Settings, auth: dict[str, str]
) -> None:
    fake = FakeDetector(name="doc-check", version="2026.12.1", engine_kind=v1.EngineKind.DOCUMENT)
    request = golden("analyze-request.json")
    request["detector"] = "doc-check"
    request["engine_kind"] = "document"
    request["correlation_id"] = "chk_0000000000007000800000000000abcd"
    with TestClient(create_app(settings, registry=registry_with(fake))) as client:
        response = client.post("/v1/analyze", json=request, headers=auth)
    body = response.json()
    assert body["correlation_id"] == "chk_0000000000007000800000000000abcd"
    assert body["detector"] == {
        "name": "doc-check",
        "version": "2026.12.1",
        "engine_kind": "document",
    }


def test_unknown_request_fields_are_ignored(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str]
) -> None:
    request = golden("analyze-request-extra-field.json")
    request["inputs"][0]["future_evidence_field"] = 1
    response = fake_client.post("/v1/analyze", json=request, headers=auth)
    assert response.status_code == 200
    assert fake.received == [_parsed("analyze-request.json")]


@pytest.mark.parametrize("engine_kind", sorted(set(v1.EngineKind) - {v1.EngineKind.FACE_LIVENESS}))
def test_detector_of_another_engine_kind_is_404(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str], engine_kind: v1.EngineKind
) -> None:
    # The Core asks for the kind its check needs; a detector of another kind must not run,
    # even if it accepts the input format. 404 maps to engine_unavailable in the Core.
    request = golden("analyze-request.json")
    request["engine_kind"] = engine_kind.value
    response = fake_client.post("/v1/analyze", json=request, headers=auth)
    body = assert_problem(response, 404, "detector_not_found")
    assert body["detail"] == (
        f"Detector 'face-liveness' does not implement engine kind '{engine_kind.value}'."
    )
    assert fake.received == []


@pytest.mark.parametrize("status", [v1.DetectorStatus.LOADING, v1.DetectorStatus.UNAVAILABLE])
def test_detector_that_is_not_available_is_503(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str], status: v1.DetectorStatus
) -> None:
    fake.status = status
    response = fake_client.post("/v1/analyze", json=golden("analyze-request.json"), headers=auth)
    body = assert_problem(response, 503, "detector_unavailable")
    assert body["detail"] == f"Detector 'face-liveness' is {status}, not available."
    assert fake.received == []


def test_input_kind_the_detector_does_not_accept_is_422(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str]
) -> None:
    request = golden("analyze-request.json")
    request["inputs"].append({**request["inputs"][0], "kind": "audio"})
    response = fake_client.post("/v1/analyze", json=request, headers=auth)
    body = assert_problem(response, 422, "unsupported_input")
    assert body["errors"] == [
        {
            "field": "inputs[1].kind",
            "code": "unsupported_input",
            "message": "The detector does not accept this input kind.",
        }
    ]
    assert fake.received == []


def test_result_that_breaks_the_contract_is_500_and_not_logged(
    settings: Settings, auth: dict[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    bad = DetectorResult.model_construct(
        outcome=v1.Outcome.PASS,
        risk_score=0.4242,
        confidence=1.7373,  # out of range
        assurance=v1.Assurance.SUBSTANTIAL,
        signals=[],
    )
    caplog.set_level(logging.INFO)
    with TestClient(
        create_app(settings, registry=registry_with(FakeDetector(result=bad)))
    ) as client:
        response = client.post("/v1/analyze", json=golden("analyze-request.json"), headers=auth)

    assert_problem(response, 500, "internal_error")
    events = [r.msg for r in caplog.records if isinstance(r.msg, dict)]
    [violation] = [e for e in events if e["event"] == "detector.invalid_result"]
    assert violation["detector"] == "face-liveness"
    assert violation["violations"] == [{"field": "confidence", "code": "less_than_equal"}]
    assert "1.7373" not in caplog.text
    assert "0.4242" not in caplog.text


def test_result_of_the_wrong_type_is_500(settings: Settings, auth: dict[str, str]) -> None:
    wrong = cast(DetectorResult, {"outcome": "pass"})
    with TestClient(
        create_app(settings, registry=registry_with(FakeDetector(result=wrong)))
    ) as client:
        response = client.post("/v1/analyze", json=golden("analyze-request.json"), headers=auth)
    assert_problem(response, 500, "internal_error")


def test_detector_exception_is_500_without_internals(
    fake: FakeDetector, fake_client: TestClient, auth: dict[str, str]
) -> None:
    fake.error = RuntimeError("model crashed on evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d")
    rendered = io.StringIO()
    configure_logging(LogLevel.INFO, LogFormat.JSON, stream=rendered)
    try:
        response = fake_client.post(
            "/v1/analyze", json=golden("analyze-request.json"), headers=auth
        )
    finally:
        configure_logging(LogLevel.INFO, LogFormat.JSON)
    assert_problem(response, 500, "internal_error")
    for text in (response.text, rendered.getvalue()):
        assert "crashed" not in text
        assert "evidence://" not in text
    assert "unhandled_exception" in rendered.getvalue()


# --- registry ----------------------------------------------------------------------------


def test_registry_rejects_duplicate_names() -> None:
    registry = registry_with(FakeDetector())
    with pytest.raises(ValueError, match="already registered"):
        registry.register(FakeDetector(version="other"))
    assert len(registry) == 1


@pytest.mark.parametrize(
    "detector",
    [
        FakeDetector(name="Face Liveness"),
        FakeDetector(name="-leading-dash"),
        FakeDetector(name="x" * 65),
        FakeDetector(version=""),
        FakeDetector(version="v" * 65),
        FakeDetector(version="1.0\x00"),
        FakeDetector(name="face-liveness\x00"),
    ],
)
def test_registry_rejects_invalid_descriptors(detector: FakeDetector) -> None:
    registry = DetectorRegistry()
    with pytest.raises(ValidationError):
        registry.register(detector)
    assert len(registry) == 0
