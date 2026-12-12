"""HTTP routes: unversioned health checks and the ``/v1`` contract.

ServiceTokenMiddleware authenticates every ``/v1`` request before it reaches these routes.
"""

import time
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from truvia_inference import SERVICE_NAME, __version__
from truvia_inference.contracts import v1
from truvia_inference.detectors import Detector, DetectorRegistry, DetectorResult
from truvia_inference.logs import get_logger
from truvia_inference.problems import ProblemError, field_path, validation_problem

log = get_logger(__name__)

health_router = APIRouter(prefix="/health", tags=["health"])
v1_router = APIRouter(prefix="/v1", tags=["v1"])


def _registry_of(request: Request) -> DetectorRegistry | None:
    registry = getattr(request.state, "registry", None)  # lifespan state (app.py)
    return registry if isinstance(registry, DetectorRegistry) else None


def get_registry(request: Request) -> DetectorRegistry:
    registry = _registry_of(request)
    if registry is None:  # the lifespan has not run
        raise ProblemError("service_unavailable")
    return registry


RegistryDep = Annotated[DetectorRegistry, Depends(get_registry)]


@health_router.get("/live")
async def live() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": __version__}


@health_router.get("/ready", responses={503: {"description": "Not ready"}})
async def ready(request: Request) -> JSONResponse:
    registry = _registry_of(request)
    detectors: dict[str, Any] = (
        {"status": "ok", "count": len(registry)}
        if registry is not None
        else {"status": "unavailable", "count": 0}
    )
    body = {
        "status": detectors["status"],
        "service": SERVICE_NAME,
        "version": __version__,
        "checks": {"detectors": detectors},
    }
    return JSONResponse(body, status_code=200 if registry is not None else 503)


@v1_router.get("/detectors")
async def list_detectors(registry: RegistryDep) -> v1.DetectorList:
    return v1.DetectorList(detectors=registry.describe())


@v1_router.post("/analyze")
async def analyze(request: Request, registry: RegistryDep) -> v1.AnalyzeResponse:
    body = await read_json_body(request, v1.AnalyzeRequest)
    detector = registry.get(body.detector)
    if detector is None:
        raise ProblemError(
            "detector_not_found", f"No detector named '{body.detector}' is registered."
        )
    if detector.engine_kind != body.engine_kind:
        # Never run a detector for a check of another kind: its result would be recorded
        # as evidence of a verification it did not perform.
        raise ProblemError(
            "detector_not_found",
            f"Detector '{body.detector}' does not implement engine kind '{body.engine_kind}'.",
        )
    status = detector.status
    if status != v1.DetectorStatus.AVAILABLE:
        raise ProblemError(
            "detector_unavailable", f"Detector '{body.detector}' is {status}, not available."
        )
    rejected = [
        i for i, evidence in enumerate(body.inputs) if evidence.kind not in detector.accepted_inputs
    ]
    if rejected:
        raise ProblemError(
            "unsupported_input",
            f"Detector '{body.detector}' does not accept one or more input kinds.",
            errors=[
                v1.FieldError(
                    field=f"inputs[{i}].kind",
                    code="unsupported_input",
                    message="The detector does not accept this input kind.",
                )
                for i in rejected
            ],
        )

    started = time.perf_counter_ns()
    result: object = await detector.analyze(body)
    duration_ms = (time.perf_counter_ns() - started) // 1_000_000
    return _response(body, detector, result, duration_ms)


async def read_json_body[M: BaseModel](request: Request, model: type[M]) -> M:
    """Validate the body in pydantic's JSON mode: 415 unless it is declared
    ``application/json``, 400 if it is not valid JSON, 422 if it does not validate."""
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise ProblemError("unsupported_media_type")
    try:
        return model.model_validate_json(await request.body())
    except ValidationError as exc:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        raise validation_problem(errors) from None


def _response(
    request: v1.AnalyzeRequest, detector: Detector, result: object, duration_ms: int
) -> v1.AnalyzeResponse:
    """The contract response: the request's correlation id, the detector's own name, version
    and engine kind, and its result. A result that breaks the contract is this service's 500,
    never the caller's 422."""
    if isinstance(result, DetectorResult):
        try:
            return v1.AnalyzeResponse.model_validate(
                {
                    "correlation_id": request.correlation_id,
                    "detector": {
                        "name": detector.name,
                        "version": detector.version,
                        "engine_kind": detector.engine_kind,
                    },
                    **result.model_dump(),
                    "duration_ms": duration_ms,
                }
            )
        except ValidationError as exc:
            # Locations and types only: the values are check results, which are never logged.
            violations = [
                {"field": field_path(error["loc"]), "code": error["type"]}
                for error in exc.errors(
                    include_url=False, include_context=False, include_input=False
                )
            ]
    else:
        violations = [{"field": "", "code": "not_a_detector_result"}]
    log.error("detector.invalid_result", detector=detector.name, violations=violations)
    raise ProblemError("internal_error")
