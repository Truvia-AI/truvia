from fastapi import FastAPI
from fastapi.testclient import TestClient

from fakes import FakeDetector, registry_with
from support import assert_problem
from truvia_inference.app import create_app
from truvia_inference.settings import Settings


def test_live(client: TestClient) -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "inference", "version": "0.1.0"}


def test_ready_reports_the_empty_registry(client: TestClient) -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "inference",
        "version": "0.1.0",
        "checks": {"detectors": {"status": "ok", "count": 0}},
    }


def test_ready_counts_registered_detectors(settings: Settings) -> None:
    app = create_app(settings, registry=registry_with(FakeDetector()))
    with TestClient(app) as client:
        response = client.get("/health/ready")
    assert response.json()["checks"] == {"detectors": {"status": "ok", "count": 1}}


def test_not_ready_before_the_lifespan_runs(app: FastAPI, auth: dict[str, str]) -> None:
    client = TestClient(app)  # no `with`: the lifespan never runs
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "unavailable"
    assert response.json()["checks"] == {"detectors": {"status": "unavailable", "count": 0}}
    assert_problem(client.get("/v1/detectors", headers=auth), 503, "service_unavailable")


def test_health_routes_need_no_token(client: TestClient) -> None:
    assert client.get("/health/live", headers={"Authorization": "Bearer wrong"}).status_code == 200
    assert client.get("/health/ready").status_code == 200
