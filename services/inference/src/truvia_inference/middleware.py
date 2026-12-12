"""Pure-ASGI middleware, outermost first: request id, ``/v1`` authentication, body limit.

Pure ASGI rather than BaseHTTPMiddleware: each request stays in one task, so the request
id bound to the logging contextvars reaches every log line, and the 401 and 413 answers
are sent before FastAPI routes the request or parses its body.
"""

import hmac
import time

import structlog
from pydantic import SecretStr
from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from truvia_inference.logs import get_logger
from truvia_inference.problems import problem_response
from truvia_inference.request_id import REQUEST_ID_HEADER, resolve_request_id

V1_PREFIX = "/v1"

access_log = get_logger("truvia_inference.access")


class RequestIdMiddleware:
    """Assigns the request id, echoes it as ``X-Request-Id`` and writes the access log."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = resolve_request_id(Headers(scope=scope).get(REQUEST_ID_HEADER))
        scope.setdefault("state", {})["request_id"] = request_id  # see request_id_of()
        status = 500  # if nothing is sent, ServerErrorMiddleware answers 500
        started = time.perf_counter()

        async def send_with_request_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        with structlog.contextvars.bound_contextvars(request_id=request_id):
            try:
                await self.app(scope, receive, send_with_request_id)
            finally:
                # The route template, never the raw path or query string. None when no
                # route matched (404) or authentication answered before routing (401).
                route = scope.get("route")
                access_log.info(
                    "http.request",
                    method=scope["method"],
                    route=getattr(route, "path", None),
                    status=status,
                    duration_ms=round((time.perf_counter() - started) * 1000, 2),
                )


class PayloadTooLargeError(HTTPException):
    def __init__(self) -> None:
        super().__init__(status_code=413)


class BodyLimitMiddleware:
    """Rejects bodies over ``max_bytes`` with a 413 problem. Runs inside
    ServiceTokenMiddleware, so only authenticated ``/v1`` requests (and unversioned routes)
    reach it.

    Not ``FastAPI(max_body_size=...)``: when the declared length is over the limit,
    Starlette's limiter answers with plain text and bypasses the exception handlers.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _content_length(scope)
        if declared is not None and declared > self.max_bytes:
            await problem_response(scope, "payload_too_large")(scope, receive, send)
            return

        received = 0

        async def limited_receive() -> Message:
            # Chunked bodies declare no length: count the bytes as they are read.
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise PayloadTooLargeError  # answered by the HTTPException handler
            return message

        await self.app(scope, limited_receive, send)


class ServiceTokenMiddleware:
    """Requires ``Authorization: Bearer <token>`` on every ``/v1`` request, before the body
    limit, routing and body parsing, so an unknown path, a malformed body or an oversized
    declared length still gets 401. It reads headers only."""

    def __init__(self, app: ASGIApp, *, token: SecretStr) -> None:
        self.app = app
        self._expected = token.get_secret_value().encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and _is_v1(scope["path"]) and not self._authorized(scope):
            response = problem_response(
                scope, "unauthenticated", headers={"WWW-Authenticate": "Bearer"}
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)

    def _authorized(self, scope: Scope) -> bool:
        values = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(values) != 1:
            return False
        scheme, _, credentials = values[0].partition(b" ")
        # Raw header bytes on both sides: compare_digest on str raises TypeError for
        # non-ASCII input, which the client controls.
        return scheme.lower() == b"bearer" and hmac.compare_digest(
            credentials.lstrip(b" "), self._expected
        )


def _is_v1(path: str) -> bool:
    return path == V1_PREFIX or path.startswith(V1_PREFIX + "/")


def _content_length(scope: Scope) -> int | None:
    for name, value in scope["headers"]:
        # bytes.isdigit() is ASCII-only, unlike str.isdigit().
        if name == b"content-length" and value.isdigit():
            return int(value)
    return None
