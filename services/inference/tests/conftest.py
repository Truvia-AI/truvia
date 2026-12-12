import logging
import os
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr

from support import TOKEN
from truvia_inference.app import create_app
from truvia_inference.settings import ENV_PREFIX, Environment, Settings

# The test client logs every request URL at INFO; keep it out of the service's log output.
logging.getLogger("httpx2").setLevel(logging.WARNING)


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings read TRUVIA_INFERENCE_*: keep the developer's environment out of the tests."""
    for name in list(os.environ):
        if name.upper().startswith(ENV_PREFIX):
            monkeypatch.delenv(name)


@pytest.fixture
def settings() -> Settings:
    return Settings(token=SecretStr(TOKEN), env=Environment.TEST)


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    # `with` runs the lifespan; raise_server_exceptions=False lets tests assert on the 500.
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture
def auth() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}
