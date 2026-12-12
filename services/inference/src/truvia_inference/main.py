"""Entry points.

* ASGI: ``uvicorn truvia_inference.main:app``. The container image runs this on 0.0.0.0:8000.
* Console: ``truvia-inference`` (used by ``make dev-inference``) serves the same app on
  127.0.0.1 and ``TRUVIA_INFERENCE_PORT``, for local development.

Importing this module reads ``TRUVIA_INFERENCE_*`` from the environment and exits with a
readable message if the configuration is invalid.
"""

import uvicorn

from truvia_inference.app import create_app
from truvia_inference.settings import load_settings

LOCAL_HOST = "127.0.0.1"

settings = load_settings()
app = create_app(settings)


def run() -> None:
    """Serve the app on loopback. ``create_app`` has already configured logging."""
    uvicorn.run(
        app,
        host=LOCAL_HOST,
        port=settings.port,
        log_config=None,  # keep the structlog configuration
        access_log=False,  # RequestIdMiddleware writes the access log
        proxy_headers=False,
        server_header=False,
    )
