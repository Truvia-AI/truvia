"""Request correlation: the ``X-Request-Id`` header, kept when well formed, else generated."""

import re
import uuid

from starlette.types import Scope

REQUEST_ID_HEADER = "X-Request-Id"
_VALID_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def new_request_id() -> str:
    """``req_<32 hex>``, from a time-ordered UUIDv7 like the Core's request ids."""
    return f"req_{uuid.uuid7().hex}"


def resolve_request_id(incoming: str | None) -> str:
    """Keep a well-formed incoming id (the Core sends its own ``req_...``), else generate one."""
    if incoming is not None and _VALID_REQUEST_ID.fullmatch(incoming):
        return incoming
    return new_request_id()


def request_id_of(scope: Scope) -> str:
    """The id RequestIdMiddleware assigned to this request (assigned here if it did not run)."""
    state = scope.setdefault("state", {})
    request_id = state.get("request_id")
    if not isinstance(request_id, str):
        request_id = state["request_id"] = new_request_id()
    return request_id
