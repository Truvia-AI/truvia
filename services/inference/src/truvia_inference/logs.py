"""Structured logging: structlog events, with stdlib records (uvicorn, libraries) rendered
by the same JSON (or pretty console) formatter.

Content rules (docs/architecture.md section 10): log Truvia ids, route templates, methods,
statuses, enum values and latency. Never bodies, credentials, evidence URIs, check results
or submitted values.

Exceptions, in both formats, are logged as type names and frames (file, line, function)
only: never their messages, notes or frame locals. Messages of detector and library
exceptions routinely embed the data being processed (an evidence URI, a signed URL, a
pydantic ``input_value``), and the renderers below drop them for every record, the service's
own and those propagated from uvicorn or libraries alike.
"""

import logging
import sys
import traceback
from typing import Any, TextIO

import structlog
from structlog.typing import ExcInfo, Processor

from truvia_inference.settings import LogFormat, LogLevel


class _ServiceHandler(logging.StreamHandler[TextIO]):
    """Marks the handler this module installs, so reconfiguring replaces only it."""


class _DropDuplicateAsgiException(logging.Filter):
    """The 500 handler logs the error with its request id, then Starlette re-raises it and
    uvicorn would log the same traceback again without one."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not record.getMessage().startswith("Exception in ASGI application")


def _without_messages(stacks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop every exception's message and notes, recursing into exception groups. A
    SyntaxError keeps its position but loses its source text and message."""
    for stack in stacks:
        stack.pop("exc_value", None)
        stack.pop("exc_notes", None)
        syntax_error = stack.get("syntax_error")
        if isinstance(syntax_error, dict):
            syntax_error.pop("line", None)
            syntax_error.pop("msg", None)
        for nested in stack.get("exceptions", ()):
            _without_messages(nested)
    return stacks


class _TypesAndFramesDict:
    """JSON tracebacks: structlog's structured form without frame locals (not
    processors.dict_tracebacks, whose transformer defaults to show_locals=True), with every
    message and note removed."""

    def __init__(self) -> None:
        self._transform = structlog.tracebacks.ExceptionDictTransformer(show_locals=False)

    def __call__(self, exc_info: ExcInfo) -> list[dict[str, Any]]:
        return _without_messages(self._transform(exc_info))


def _type_name(exc: BaseException) -> str:
    cls = type(exc)
    return (
        cls.__qualname__ if cls.__module__ == "builtins" else f"{cls.__module__}.{cls.__qualname__}"
    )


def _types_and_frames(
    exc: BaseException, seen: set[int] | None = None, indent: str = ""
) -> list[str]:
    """Lines for ``exc`` and its chain, oldest first like Python's own tracebacks, but with
    only the frames and the type name of each exception."""
    seen = set() if seen is None else seen
    seen.add(id(exc))
    lines: list[str] = []
    cause, context = exc.__cause__, exc.__context__
    if cause is not None and id(cause) not in seen:
        lines += _types_and_frames(cause, seen, indent)
        lines += ["", f"{indent}The above exception was the direct cause of the following:", ""]
    elif context is not None and not exc.__suppress_context__ and id(context) not in seen:
        lines += _types_and_frames(context, seen, indent)
        lines += ["", f"{indent}During handling of the above exception, another occurred:", ""]
    frames = traceback.extract_tb(exc.__traceback__)
    if frames:
        lines.append(f"{indent}Traceback (most recent call last):")
        lines += [f'{indent}  File "{f.filename}", line {f.lineno}, in {f.name}' for f in frames]
    lines.append(f"{indent}{_type_name(exc)}")
    if isinstance(exc, BaseExceptionGroup):
        total = len(exc.exceptions)
        for number, nested in enumerate(exc.exceptions, start=1):
            lines.append(f"{indent}  +-- sub-exception {number} of {total}:")
            lines += _types_and_frames(nested, seen, indent + "  |   ")
    return lines


def _plain_types_and_frames(sio: TextIO, exc_info: ExcInfo) -> None:
    """Console tracebacks: frames and type names only. Not structlog.dev.plain_traceback,
    which prints each exception's message."""
    sio.write("\n" + "\n".join(_types_and_frames(exc_info[1])))


def configure_logging(level: LogLevel, fmt: LogFormat, stream: TextIO | None = None) -> None:
    """Configure structlog and the root logger. Safe to call again (each app does)."""
    shared: list[Processor] = [
        structlog.contextvars.merge_contextvars,  # request_id, bound per request
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            *shared,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    output = stream if stream is not None else sys.stdout
    renderers: list[Processor]
    if fmt is LogFormat.JSON:
        renderers = [
            structlog.processors.ExceptionRenderer(_TypesAndFramesDict()),
            structlog.processors.JSONRenderer(),
        ]
    else:
        renderers = [
            structlog.dev.ConsoleRenderer(
                colors=output.isatty(), exception_formatter=_plain_types_and_frames
            )
        ]

    handler = _ServiceHandler(output)
    handler.setLevel(level.upper())  # also applies to records propagated from uvicorn
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=shared,
            processors=[structlog.stdlib.ProcessorFormatter.remove_processors_meta, *renderers],
        )
    )
    root = logging.getLogger()
    root.handlers = [h for h in root.handlers if not isinstance(h, _ServiceHandler)] + [handler]
    root.setLevel(level.upper())

    # uvicorn logs through the root handler. Its access log stays off: RequestIdMiddleware
    # writes ours, with the request id and route template and without client addresses.
    for name in ("uvicorn", "uvicorn.error"):
        uvicorn_logger = logging.getLogger(name)
        uvicorn_logger.handlers.clear()
        uvicorn_logger.propagate = True
    logging.getLogger("uvicorn.access").disabled = True
    uvicorn_error = logging.getLogger("uvicorn.error")
    if not any(isinstance(f, _DropDuplicateAsgiException) for f in uvicorn_error.filters):
        uvicorn_error.addFilter(_DropDuplicateAsgiException())


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.stdlib.get_logger(name)
