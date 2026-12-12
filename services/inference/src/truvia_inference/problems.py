"""RFC 9457 problem details (``application/problem+json``) for every error response."""

from collections.abc import Callable, Coroutine, Iterable, Mapping, Sequence
from typing import Any, Literal, NamedTuple

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import Scope

from truvia_inference.contracts import v1
from truvia_inference.logs import get_logger
from truvia_inference.request_id import REQUEST_ID_HEADER, request_id_of

PROBLEM_JSON = "application/problem+json"

type ProblemCode = Literal[
    "invalid_request",
    "unauthenticated",
    "not_found",
    "method_not_allowed",
    "payload_too_large",
    "unsupported_media_type",
    "validation_failed",
    "internal_error",
    "service_unavailable",
    "detector_not_found",
    "detector_unavailable",
    "unsupported_input",
]


class _Spec(NamedTuple):
    status: int
    title: str
    detail: str  # used when the caller gives no specific detail


# The code vocabulary of docs/architecture.md section 11, plus the inference codes.
_SPECS: dict[ProblemCode, _Spec] = {
    "invalid_request": _Spec(400, "Invalid request", "The request is malformed."),
    "unauthenticated": _Spec(401, "Unauthenticated", "Missing or invalid credentials."),
    "not_found": _Spec(404, "Not found", "The requested resource does not exist."),
    "method_not_allowed": _Spec(
        405, "Method not allowed", "The method is not allowed for this resource."
    ),
    "payload_too_large": _Spec(413, "Payload too large", "The request body is too large."),
    "unsupported_media_type": _Spec(
        415, "Unsupported media type", "The request body must be application/json."
    ),
    "validation_failed": _Spec(
        422, "Validation failed", "The request body contains invalid fields."
    ),
    "internal_error": _Spec(500, "Internal error", "An unexpected error occurred."),
    "service_unavailable": _Spec(503, "Service unavailable", "The service is not ready."),
    "detector_not_found": _Spec(404, "Detector not found", "No such detector is registered."),
    "detector_unavailable": _Spec(503, "Detector unavailable", "The detector is not available."),
    "unsupported_input": _Spec(
        422, "Unsupported input", "The detector does not accept one or more inputs."
    ),
}
_CODE_BY_STATUS: dict[int, ProblemCode] = {
    404: "not_found",
    405: "method_not_allowed",
    413: "payload_too_large",
}

log = get_logger(__name__)


class ProblemError(Exception):
    """Raise from routes and dependencies to answer with a problem."""

    def __init__(
        self,
        code: ProblemCode,
        detail: str | None = None,
        *,
        errors: Sequence[v1.FieldError] = (),
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(code)  # the code only: a detail may name request values
        self.code: ProblemCode = code
        self.detail = detail
        self.errors = tuple(errors)
        self.headers = dict(headers or {})


def problem_response(
    scope: Scope,
    code: ProblemCode,
    *,
    detail: str | None = None,
    status: int | None = None,
    errors: Sequence[v1.FieldError] = (),
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """A problem response carrying the request id in the body and the header."""
    spec = _SPECS[code]
    request_id = request_id_of(scope)
    problem = v1.Problem(
        type=f"urn:truvia:problem:{code}",
        title=spec.title,
        status=status if status is not None else spec.status,
        code=code,
        detail=detail or spec.detail,
        request_id=request_id,
        errors=list(errors) or None,
    )
    return JSONResponse(
        problem.model_dump(mode="json"),
        status_code=problem.status,
        media_type=PROBLEM_JSON,
        # The 500 response bypasses RequestIdMiddleware (see _on_unhandled): set it here too.
        headers={**(headers or {}), REQUEST_ID_HEADER: request_id},
    )


def validation_problem(errors: Iterable[Mapping[str, Any]]) -> ProblemError:
    """400 for malformed JSON, else 422 listing ``{field, code, message}`` per error.

    Only each error's location, type and message are used. Its ``input`` and ``ctx`` are
    dropped because they hold submitted values.
    """
    items = list(errors)
    if any(error["type"] == "json_invalid" for error in items):
        return ProblemError("invalid_request", "The request body is not valid JSON.")
    return ProblemError(
        "validation_failed",
        errors=[
            v1.FieldError(
                field=field_path(error["loc"]), code=str(error["type"]), message=str(error["msg"])
            )
            for error in items
        ],
    )


def field_path(loc: Iterable[str | int]) -> str:
    """``("inputs", 0, "sha256")`` -> ``inputs[0].sha256``; the empty path is the body."""
    path = ""
    for part in loc:
        if isinstance(part, int):
            path += f"[{part}]"
        else:
            path += f".{part}" if path else part
    return path


async def _on_problem(request: Request, exc: ProblemError) -> Response:
    return problem_response(
        request.scope, exc.code, detail=exc.detail, errors=exc.errors, headers=exc.headers
    )


async def _on_http_exception(request: Request, exc: StarletteHTTPException) -> Response:
    # Starlette's class, so the router's 404/405 and the body limit's 413 land here.
    code = _CODE_BY_STATUS.get(exc.status_code)
    if code is None:
        code = "internal_error" if exc.status_code >= 500 else "invalid_request"
    # Our wording replaces the framework's ("Not Found"); headers such as Allow are kept.
    return problem_response(request.scope, code, status=exc.status_code, headers=exc.headers)


async def _on_request_validation(request: Request, exc: RequestValidationError) -> Response:
    # Safety net: routes parse bodies themselves (routes.read_json_body), so this only fires
    # for parameters FastAPI validates. FastAPI's default answer would echo the input.
    return await _on_problem(request, validation_problem(exc.errors()))


async def _on_unhandled(request: Request, exc: Exception) -> Response:
    # Runs in ServerErrorMiddleware, outside RequestIdMiddleware: the request's contextvars
    # are already reset, so bind the id explicitly. Starlette re-raises after responding.
    log.error("unhandled_exception", request_id=request_id_of(request.scope), exc_info=exc)
    return problem_response(request.scope, "internal_error")


# For FastAPI(exception_handlers=...), whose parameter type accepts these narrow handler
# signatures under mypy --strict (app.add_exception_handler does not).
PROBLEM_HANDLERS: dict[
    int | type[Exception], Callable[[Request, Any], Coroutine[Any, Any, Response]]
] = {
    ProblemError: _on_problem,
    StarletteHTTPException: _on_http_exception,
    RequestValidationError: _on_request_validation,
    Exception: _on_unhandled,  # 500: installed in ServerErrorMiddleware
}
