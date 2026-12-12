"""Detector protocol and registry.

No detector is registered: no real detection engine exists yet, and none may be faked
outside tests (tests/fakes.py holds the only test double). See README.md for how to add
a real one.
"""

from collections.abc import Sequence
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from truvia_inference.contracts import v1


class DetectorResult(BaseModel):
    """A detector's assessment. The service adds ``correlation_id``, ``detector`` and
    ``duration_ms``, and validates the whole response against the contract.

    Return ``inconclusive`` rather than a low-confidence ``pass`` or ``fail``. Emit only
    signal codes from docs/api/signals.md, and an assurance within the engine kind's
    ceiling: the Core rejects anything else.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    outcome: v1.Outcome
    risk_score: v1.UnitInterval | None
    confidence: v1.UnitInterval | None
    assurance: v1.Assurance
    signals: list[v1.Signal] = Field(default_factory=list, max_length=v1.MAX_SIGNALS)


class Detector(Protocol):
    """A detector the service can host. Plain attributes satisfy the properties."""

    @property
    def name(self) -> str:
        """Unique, ``^[a-z0-9][a-z0-9._-]{0,63}$``; the Core binds ``inference:<name>``."""
        ...

    @property
    def version(self) -> str:
        """The implementation version (at most 64 characters), reported with each result."""
        ...

    @property
    def engine_kind(self) -> v1.EngineKind: ...

    @property
    def accepted_inputs(self) -> Sequence[v1.InputKind]: ...

    @property
    def status(self) -> v1.DetectorStatus:
        """Read on every request: only ``available`` detectors are called."""
        ...

    async def analyze(self, request: v1.AnalyzeRequest) -> DetectorResult:
        """Assess the referenced evidence. Never persist, cache or log the evidence or its
        URIs beyond this call."""
        ...


def describe(detector: Detector) -> v1.Detector:
    """The detector's contract descriptor, validated (name pattern, version length, enums)."""
    return v1.Detector(
        name=detector.name,
        version=detector.version,
        engine_kind=detector.engine_kind,
        accepted_inputs=list(detector.accepted_inputs),
        status=detector.status,
    )


class DetectorRegistry:
    """The detectors this process hosts, by name, in registration order."""

    def __init__(self) -> None:
        self._detectors: dict[str, Detector] = {}

    def register(self, detector: Detector) -> None:
        name = describe(detector).name  # fails fast on an invalid descriptor
        if name in self._detectors:
            msg = f"detector {name!r} is already registered"
            raise ValueError(msg)
        self._detectors[name] = detector

    def get(self, name: str) -> Detector | None:
        return self._detectors.get(name)

    def describe(self) -> list[v1.Detector]:
        return [describe(detector) for detector in self._detectors.values()]

    def __len__(self) -> int:
        return len(self._detectors)
