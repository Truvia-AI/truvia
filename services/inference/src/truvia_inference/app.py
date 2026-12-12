"""Application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TypedDict

from fastapi import FastAPI
from starlette.middleware import Middleware

from truvia_inference import __version__
from truvia_inference.detectors import DetectorRegistry
from truvia_inference.logs import configure_logging, get_logger
from truvia_inference.middleware import (
    BodyLimitMiddleware,
    RequestIdMiddleware,
    ServiceTokenMiddleware,
)
from truvia_inference.problems import PROBLEM_HANDLERS
from truvia_inference.routes import health_router, v1_router
from truvia_inference.settings import Environment, Settings

MAX_BODY_BYTES = 64 * 1024

log = get_logger(__name__)


class LifespanState(TypedDict):
    """Copied into each request's ``request.state``."""

    registry: DetectorRegistry


def create_app(settings: Settings, registry: DetectorRegistry | None = None) -> FastAPI:
    """Build the service.

    ``registry`` lets tests inject test doubles. In production it is None and the lifespan
    builds the registry, which is empty: no real detector exists yet.
    """
    configure_logging(settings.log_level, settings.log_format)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[LifespanState]:
        # Real detectors will be registered (and their models loaded) here.
        detectors = registry if registry is not None else DetectorRegistry()
        log.info("startup", env=settings.env, detectors=len(detectors))
        try:
            yield {"registry": detectors}
        finally:
            log.info("shutdown")

    docs = settings.env is Environment.DEVELOPMENT
    app = FastAPI(
        title="Truvia inference service",
        version=__version__,
        lifespan=lifespan,
        # Outermost first. The 401 and 413 problems carry the request id. Authentication
        # runs before the body limit, routing and body parsing, so a /v1 request without a
        # valid token gets 401 whatever its path, body or declared length.
        middleware=[
            Middleware(RequestIdMiddleware),
            Middleware(ServiceTokenMiddleware, token=settings.token),
            Middleware(BodyLimitMiddleware, max_bytes=MAX_BODY_BYTES),
        ],
        exception_handlers=PROBLEM_HANDLERS,
        # A trailing-slash variant is a 404 problem, not a redirect.
        redirect_slashes=False,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.include_router(health_router)
    app.include_router(v1_router)
    return app
