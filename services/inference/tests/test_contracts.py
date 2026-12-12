"""Golden fixtures (contracts/inference/v1/examples) and contract model validation."""

import json
import math
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from support import EXAMPLES, golden
from truvia_inference.contracts import v1

# Every fixture, with the model it must parse as.
MODELS: dict[str, type[BaseModel]] = {
    "analyze-request.json": v1.AnalyzeRequest,
    "analyze-request-extra-field.json": v1.AnalyzeRequest,
    "analyze-response.json": v1.AnalyzeResponse,
    "detector-list.json": v1.DetectorList,
    "detector-list-empty.json": v1.DetectorList,
    "problem-detector-not-found.json": v1.Problem,
}
# Tolerant-reader fixtures: accepted, with their unknown fields dropped.
UNKNOWN_FIELDS = {"analyze-request-extra-field.json": "future_field_from_newer_core"}


def canonical(value: Any) -> str:
    """Whitespace-free JSON. Key order and number types (1 vs 1.0) still count."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def test_every_fixture_has_a_model() -> None:
    files = sorted(path.name for path in EXAMPLES.iterdir() if path.is_file())
    assert files == sorted(MODELS), "map each fixture in contracts/inference/v1/examples to a model"


@pytest.mark.parametrize("name", sorted(MODELS.keys() - UNKNOWN_FIELDS.keys()))
def test_fixture_round_trips_exactly(name: str) -> None:
    raw = (EXAMPLES / name).read_bytes()
    parsed = MODELS[name].model_validate_json(raw)
    assert canonical(json.loads(parsed.model_dump_json())) == canonical(json.loads(raw))
    assert canonical(parsed.model_dump(mode="json")) == canonical(json.loads(raw))


@pytest.mark.parametrize("name", sorted(UNKNOWN_FIELDS))
def test_fixture_with_unknown_fields_is_accepted(name: str) -> None:
    parsed = MODELS[name].model_validate_json((EXAMPLES / name).read_bytes())
    expected = golden(name)
    del expected[UNKNOWN_FIELDS[name]]
    assert canonical(json.loads(parsed.model_dump_json())) == canonical(expected)


# --- requests: tolerant reader, strict known fields --------------------------------------


def _request(**changes: Any) -> dict[str, Any]:
    request: dict[str, Any] = golden("analyze-request.json")
    request.update(changes)
    return request


def _evidence(**changes: Any) -> dict[str, Any]:
    return _request(inputs=[{**golden("analyze-request.json")["inputs"][0], **changes}])


def test_unknown_fields_are_ignored_at_every_level() -> None:
    request = _evidence(extra="ignored")
    request["also"] = {"nested": True}
    parsed = v1.AnalyzeRequest.model_validate(request)
    assert parsed == v1.AnalyzeRequest.model_validate(golden("analyze-request.json"))


def test_options_default_to_an_empty_object() -> None:
    request = _request()
    del request["options"]
    assert v1.AnalyzeRequest.model_validate(request).options == {}


@pytest.mark.parametrize(
    "request_json",
    [
        _request(detector="Face"),
        _request(detector=""),
        _request(detector="face-liveness\u0000"),
        _request(engine_kind="age_estimation"),
        _request(engine_kind="Face_Liveness"),
        _request(engine_kind=None),
        _request(correlation_id="c" * 129),
        _request(inputs=[]),
        _request(inputs=golden("analyze-request.json")["inputs"] * 17),
        _request(options={"blob": "x" * 5000}),
        _evidence(kind="hologram"),
        _evidence(role="Selfie"),
        _evidence(role="selfie..frame"),
        _evidence(role="selfie." + "f" * 60),
        _evidence(uri="evidence://evd_019B1A2C3D4E7F8A9B0C1D2E3F4A5B6D"),
        _evidence(uri="evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d/frame"),
        _evidence(uri="https://example.com/evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d"),
        _evidence(content_type=""),
        _evidence(sha256="A" * 64),
        _evidence(sha256="a" * 63),
        _evidence(size_bytes=-1),
        _evidence(size_bytes="182044"),
        _evidence(size_bytes=182044.0),
    ],
)
def test_invalid_requests_are_rejected(request_json: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        v1.AnalyzeRequest.model_validate_json(json.dumps(request_json))


def test_engine_kind_is_required() -> None:
    request = _request()
    del request["engine_kind"]
    with pytest.raises(ValidationError) as caught:
        v1.AnalyzeRequest.model_validate_json(json.dumps(request))
    assert [(e["loc"], e["type"]) for e in caught.value.errors()] == [(("engine_kind",), "missing")]


def test_options_up_to_4_kib_are_accepted() -> None:
    blob = "x" * (v1.MAX_OPTIONS_BYTES - len('{"blob":""}'))
    request = v1.AnalyzeRequest.model_validate(_request(options={"blob": blob}))
    assert request.options == {"blob": blob}
    with pytest.raises(ValidationError, match="at most 4096 bytes"):
        v1.AnalyzeRequest.model_validate(_request(options={"blob": blob + "x"}))


# --- responses: exactly the contract -----------------------------------------------------


_DETECTOR_EXTRA: dict[str, Any] = {"accepted_inputs": ["audio"], "status": "available"}


def _response(**changes: Any) -> dict[str, Any]:
    response: dict[str, Any] = golden("analyze-response.json")
    response.update(changes)
    return response


@pytest.mark.parametrize(
    "response_json",
    [
        _response(surprise=1),
        _response(
            detector={
                "name": "face-liveness",
                "version": "1",
                "engine_kind": "face_liveness",
                "extra": 1,
            }
        ),
        _response(detector={"name": "face-liveness", "version": "1"}),
        _response(detector={"name": "face-liveness", "version": "1", "engine_kind": "voicex"}),
        _response(
            detector={"name": "face-liveness", "version": "1\u0000", "engine_kind": "face_liveness"}
        ),
        _response(detector={"name": "face\u0000", "version": "1", "engine_kind": "face_liveness"}),
        _response(
            signals=[
                {"code": "face.single_face_present", "severity": "info", "confidence": None, "x": 1}
            ]
        ),
        _response(outcome="maybe"),
        _response(assurance="total"),
        _response(
            signals=[
                {"code": "face.single_face_present", "severity": "critical", "confidence": None}
            ]
        ),
        _response(risk_score=-0.01),
        _response(risk_score=1.01),
        _response(confidence=math.inf),
        _response(risk_score=math.nan),
        _response(duration_ms=-1),
        _response(correlation_id=""),
        _response(
            signals=[{"code": "face.single_face_present", "severity": "info", "confidence": None}]
            * 51
        ),
    ],
)
def test_invalid_responses_are_rejected(response_json: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        v1.AnalyzeResponse.model_validate(response_json)


@pytest.mark.parametrize("version", ["\u0000", "1.0\u0000", "\u00001.0", "1.\u0000.0"])
def test_detector_versions_reject_nul(version: str) -> None:
    # The Core stores the version in jsonb, which cannot hold U+0000.
    for model, extra in ((v1.DetectorRef, {}), (v1.Detector, _DETECTOR_EXTRA)):
        with pytest.raises(ValidationError) as caught:
            model.model_validate(
                {"name": "face-liveness", "version": version, "engine_kind": "voice", **extra}
            )
        assert [e["loc"] for e in caught.value.errors()] == [("version",)]
        assert "\x00" not in str(caught.value)


@pytest.mark.parametrize("name", ["\u0000", "face\u0000", "face-liveness\u0000"])
def test_detector_names_reject_nul(name: str) -> None:
    for model, extra in ((v1.DetectorRef, {}), (v1.Detector, _DETECTOR_EXTRA)):
        with pytest.raises(ValidationError) as caught:
            model.model_validate({"name": name, "version": "1", "engine_kind": "voice", **extra})
        assert [e["loc"] for e in caught.value.errors()] == [("name",)]


def test_other_control_characters_are_not_nul() -> None:
    # Only U+0000 is unstorable; the version rule is otherwise just its length.
    ref = v1.DetectorRef(
        name="face-liveness", version="1.0\t+\u0001", engine_kind=v1.EngineKind.VOICE
    )
    assert ref.version == "1.0\t+\u0001"


def test_nan_literal_in_json_is_rejected() -> None:
    raw = json.dumps(_response()).replace('"risk_score": 0.08', '"risk_score": NaN')
    assert "NaN" in raw
    with pytest.raises(ValidationError):
        v1.AnalyzeResponse.model_validate_json(raw)


@pytest.mark.parametrize(
    "code", ["face", "Face.x", "face.", "face..x", "1face.x", "face.x-y", "f" * 63 + ".x"]
)
def test_signal_code_format(code: str) -> None:
    with pytest.raises(ValidationError):
        v1.Signal(code=code, severity=v1.Severity.INFO, confidence=None)


def test_enums_serialize_as_plain_strings() -> None:
    signal = v1.Signal(code="network.vpn_detected", severity=v1.Severity.LOW, confidence=0.5)
    assert signal.model_dump(mode="json") == {
        "code": "network.vpn_detected",
        "severity": "low",
        "confidence": 0.5,
    }


def test_problem_errors_are_omitted_only_when_absent() -> None:
    fields = {
        "type": "urn:truvia:problem:validation_failed",
        "title": "Validation failed",
        "status": 422,
        "code": "validation_failed",
        "detail": "The request body contains invalid fields.",
        "request_id": "req_1",
    }
    assert "errors" not in v1.Problem.model_validate(fields).model_dump()
    error = {"field": "inputs[0].uri", "code": "string_pattern_mismatch", "message": "m"}
    dumped = v1.Problem.model_validate({**fields, "errors": [error]}).model_dump()
    assert dumped["errors"] == [error]
