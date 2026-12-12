import importlib
import sys
from collections.abc import Iterator

import pytest
import uvicorn
from fastapi.testclient import TestClient
from pydantic import SecretStr

from support import TOKEN, assert_problem
from truvia_inference.app import create_app
from truvia_inference.settings import Environment, Settings

MAIN = "truvia_inference.main"


@pytest.fixture
def fresh_main_import() -> Iterator[None]:
    """truvia_inference.main reads the environment when imported: import it afresh."""
    sys.modules.pop(MAIN, None)
    yield
    sys.modules.pop(MAIN, None)


@pytest.mark.usefixtures("fresh_main_import")
def test_main_builds_the_app_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUVIA_INFERENCE_TOKEN", TOKEN)
    main = importlib.import_module(MAIN)
    with TestClient(main.app) as client:
        assert client.get("/health/ready").status_code == 200
        assert client.get("/v1/detectors", headers={"Authorization": f"Bearer {TOKEN}"}).json() == {
            "detectors": []
        }


@pytest.mark.usefixtures("fresh_main_import")
def test_main_exits_with_a_readable_message_on_invalid_configuration() -> None:
    with pytest.raises(SystemExit) as excinfo:
        importlib.import_module(MAIN)
    assert str(excinfo.value) == (
        "invalid configuration:\n  set TRUVIA_INFERENCE_TOKEN or TRUVIA_INFERENCE_TOKEN_FILE"
    )


@pytest.mark.usefixtures("fresh_main_import")
def test_console_runner_serves_the_app_on_loopback_and_the_configured_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUVIA_INFERENCE_TOKEN", TOKEN)
    monkeypatch.setenv("TRUVIA_INFERENCE_PORT", "9123")
    calls: list[tuple[object, dict[str, object]]] = []

    def fake_run(app: object, **kwargs: object) -> None:
        calls.append((app, kwargs))

    monkeypatch.setattr(uvicorn, "run", fake_run)
    main = importlib.import_module(MAIN)
    main.run()
    assert calls == [
        (
            main.app,
            {
                "host": "127.0.0.1",
                "port": 9123,
                "log_config": None,
                "access_log": False,
                "proxy_headers": False,
                "server_header": False,
            },
        )
    ]


@pytest.mark.parametrize(
    ("env", "served"),
    [(Environment.DEVELOPMENT, True), (Environment.TEST, False), (Environment.PRODUCTION, False)],
)
def test_api_docs_are_served_only_in_development(env: Environment, served: bool) -> None:
    app = create_app(Settings(token=SecretStr(TOKEN), env=env))
    with TestClient(app) as client:
        for path in ("/docs", "/openapi.json"):
            response = client.get(path)
            if served:
                assert response.status_code == 200
            else:
                assert_problem(response, 404, "not_found")
