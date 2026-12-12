"""Inference contract v1 (``contracts/inference/v1/README.md``).

The golden fixtures in ``contracts/inference/v1/examples`` parse with these models and
round-trip exactly; tests/test_contracts.py enforces it.

* Requests from the Core are tolerant readers: unknown fields are ignored, and known
  fields are validated strictly (patterns, ranges, lengths, enums).
* Everything the service emits forbids unknown fields, so it can only carry what the
  contract describes. Fields are declared in contract order.
"""

import json
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, field_validator
from pydantic_core import PydanticCustomError

MAX_INPUTS = 16
MAX_SIGNALS = 50
MAX_OPTIONS_BYTES = 4096


def _without_nul(value: str) -> str:
    # The Core stores detector names and versions in jsonb, which cannot hold U+0000.
    if "\x00" in value:
        raise PydanticCustomError("nul_character", "must not contain U+0000")
    return value


# The pattern already excludes U+0000 (pydantic's regex engine anchors $ at the very end);
# the validator states the rule explicitly.
DetectorName = Annotated[
    str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$"), AfterValidator(_without_nul)
]
DetectorVersion = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(_without_nul)]
CorrelationId = Annotated[str, Field(min_length=1, max_length=128)]
# ge/le already reject NaN; allow_inf_nan=False states the intent.
UnitInterval = Annotated[float, Field(ge=0.0, le=1.0, allow_inf_nan=False)]
SignalCode = Annotated[str, Field(max_length=64, pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")]


class _Inbound(BaseModel):
    """Sent by the Core: a tolerant reader."""

    # hide_input_in_errors: the text of a ValidationError never carries submitted values.
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)


class _Outbound(BaseModel):
    """Emitted by the service: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class InputKind(StrEnum):
    """Payload format of a piece of evidence."""

    IMAGE = "image"
    VIDEO = "video"
    AUDIO = "audio"
    DOCUMENT = "document"
    DEVICE_TELEMETRY = "device_telemetry"
    CHALLENGE_RESPONSE = "challenge_response"


class EngineKind(StrEnum):
    FACE_LIVENESS = "face_liveness"
    DOCUMENT = "document"
    VOICE = "voice"
    MEDIA = "media"
    BOT_DEVICE = "bot_device"
    CHALLENGE = "challenge"


class DetectorStatus(StrEnum):
    AVAILABLE = "available"
    LOADING = "loading"
    UNAVAILABLE = "unavailable"


class Outcome(StrEnum):
    PASS = "pass"  # noqa: S105 - an outcome, not a password
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class Assurance(StrEnum):
    NONE = "none"
    LOW = "low"
    SUBSTANTIAL = "substantial"
    HIGH = "high"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvidenceRef(_Inbound):
    """Evidence by reference. The service never persists, caches or logs the URI."""

    kind: InputKind
    role: str = Field(max_length=64, pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")
    uri: str = Field(pattern=r"^evidence://evd_[0-9a-f]{32}$")
    content_type: str = Field(min_length=1, max_length=128)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    # strict: a JSON integer, never "182044" or 182044.0.
    size_bytes: int = Field(ge=0, strict=True)


class AnalyzeRequest(_Inbound):
    detector: DetectorName
    # The engine kind the Core's check needs. A detector of another kind answers 404
    # detector_not_found, even if it accepts the input formats.
    engine_kind: EngineKind
    correlation_id: CorrelationId
    inputs: list[EvidenceRef] = Field(min_length=1, max_length=MAX_INPUTS)
    options: dict[str, JsonValue] = Field(default_factory=dict)

    @field_validator("options")
    @classmethod
    def _options_fit(cls, options: dict[str, JsonValue]) -> dict[str, JsonValue]:
        # Measured as compact UTF-8 JSON, as serde_json writes it on the Core side.
        encoded = json.dumps(options, ensure_ascii=False, separators=(",", ":")).encode()
        if len(encoded) > MAX_OPTIONS_BYTES:
            raise PydanticCustomError(
                "options_too_large",
                "must be at most {max_bytes} bytes as JSON",
                {"max_bytes": MAX_OPTIONS_BYTES},
            )
        return options


class Detector(_Outbound):
    name: DetectorName
    version: DetectorVersion
    engine_kind: EngineKind
    accepted_inputs: list[InputKind]
    status: DetectorStatus


class DetectorList(_Outbound):
    detectors: list[Detector]


class DetectorRef(_Outbound):
    """The implementation that actually ran; the Core records it as the check's provider and
    rejects a ``name`` or ``engine_kind`` that differs from its request."""

    name: DetectorName
    version: DetectorVersion
    engine_kind: EngineKind


class Signal(_Outbound):
    code: SignalCode
    severity: Severity
    confidence: UnitInterval | None


class AnalyzeResponse(_Outbound):
    correlation_id: CorrelationId
    detector: DetectorRef
    outcome: Outcome
    risk_score: UnitInterval | None
    confidence: UnitInterval | None
    assurance: Assurance
    signals: list[Signal] = Field(max_length=MAX_SIGNALS)
    duration_ms: int = Field(ge=0)


class FieldError(_Outbound):
    """One entry of ``Problem.errors``. ``message`` never echoes a submitted value."""

    field: str
    code: str
    message: str


class Problem(_Outbound):
    """RFC 9457 problem details, the same shape as the Core API's."""

    type: str = Field(pattern=r"^urn:truvia:problem:[a-z][a-z0-9_]*$")
    title: str
    status: int = Field(ge=400, le=599)
    code: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    detail: str
    request_id: str
    # Omitted from the JSON when absent, as in the golden fixture.
    errors: list[FieldError] | None = Field(default=None, exclude_if=lambda errors: errors is None)
