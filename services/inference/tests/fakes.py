"""TEST DOUBLES ONLY. Nothing under src/ may import this module.

The service has no real detectors and never fakes a verification result. FakeDetector lets
tests exercise the analyze path through ``create_app(settings, registry=...)``.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field

from truvia_inference.contracts import v1
from truvia_inference.detectors import DetectorRegistry, DetectorResult

# The assessment in contracts/inference/v1/examples/analyze-response.json, so responses can be
# compared with the golden file.
GOLDEN_RESULT = DetectorResult(
    outcome=v1.Outcome.PASS,
    risk_score=0.08,
    confidence=0.93,
    assurance=v1.Assurance.SUBSTANTIAL,
    signals=[
        v1.Signal(code="face.single_face_present", severity=v1.Severity.INFO, confidence=0.99),
        v1.Signal(code="media.recompression_detected", severity=v1.Severity.LOW, confidence=None),
    ],
)


@dataclass
class FakeDetector:
    """Test double for the Detector protocol: returns ``result`` or raises ``error``.

    The defaults match the golden fixtures (detector-list.json, analyze-response.json).
    """

    name: str = "face-liveness"
    version: str = "0.0.0-example"
    engine_kind: v1.EngineKind = v1.EngineKind.FACE_LIVENESS
    accepted_inputs: Sequence[v1.InputKind] = (v1.InputKind.IMAGE, v1.InputKind.VIDEO)
    status: v1.DetectorStatus = v1.DetectorStatus.AVAILABLE
    result: DetectorResult = GOLDEN_RESULT
    error: Exception | None = None
    received: list[v1.AnalyzeRequest] = field(default_factory=list)

    async def analyze(self, request: v1.AnalyzeRequest) -> DetectorResult:
        self.received.append(request)
        if self.error is not None:
            raise self.error
        return self.result


def registry_with(*detectors: FakeDetector) -> DetectorRegistry:
    registry = DetectorRegistry()
    for detector in detectors:
        registry.register(detector)
    return registry
