from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from fakes import FakeDetector, registry_with
from support import TOKEN, assert_problem, golden
from truvia_inference.app import create_app
from truvia_inference.settings import Settings

type Headers = list[tuple[bytes, bytes]]

# Raw header bytes: httpx2 refuses non-ASCII str header values.
BAD_CREDENTIALS = [
    pytest.param([], id="missing"),
    pytest.param([(b"Authorization", b"Basic " + TOKEN.encode())], id="wrong-scheme"),
    pytest.param([(b"Authorization", TOKEN.encode())], id="no-scheme"),
    pytest.param([(b"Authorization", b"Bearer")], id="no-token"),
    pytest.param([(b"Authorization", b"Bearer wrong-token")], id="wrong-token"),
    pytest.param([(b"Authorization", b"Bearer " + TOKEN[:-1].encode())], id="token-prefix"),
    pytest.param([(b"Authorization", b"Bearer " + TOKEN.encode() + b"x")], id="token-suffix"),
    pytest.param([(b"Authorization", b"Bearer t\xe9st")], id="non-ascii"),
    pytest.param([(b"Authorization", b"Bearer " + TOKEN.encode() + b"\xe9")], id="non-ascii-2"),
]


@pytest.fixture
def fake() -> FakeDetector:
    return FakeDetector()


@pytest.fixture
def fake_client(settings: Settings, fake: FakeDetector) -> Iterator[TestClient]:
    with TestClient(create_app(settings, registry=registry_with(fake))) as client:
        yield client


@pytest.mark.parametrize("headers", BAD_CREDENTIALS)
def test_v1_requires_the_service_token(client: TestClient, headers: Headers) -> None:
    response = client.get("/v1/detectors", headers=headers)
    assert_problem(response, 401, "unauthenticated")
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("headers", BAD_CREDENTIALS)
def test_401_comes_before_body_parsing(client: TestClient, headers: Headers) -> None:
    for content, content_type in [(b'{"detector": ', b"application/json"), (b"<x/>", b"text/xml")]:
        response = client.post(
            "/v1/analyze", content=content, headers=[*headers, (b"Content-Type", content_type)]
        )
        assert_problem(response, 401, "unauthenticated")  # not 400 or 415


@pytest.mark.parametrize("path", ["/v1", "/v1/", "/v1/unknown", "/v1/detectors/extra"])
def test_401_comes_before_routing(client: TestClient, path: str, auth: dict[str, str]) -> None:
    assert_problem(client.get(path), 401, "unauthenticated")
    assert_problem(
        client.get(path, headers={"Authorization": "Bearer wrong"}), 401, "unauthenticated"
    )
    assert_problem(client.get(path, headers=auth), 404, "not_found")


def test_detector_is_not_called_without_the_token(
    fake: FakeDetector, fake_client: TestClient
) -> None:
    response = fake_client.post(
        "/v1/analyze",
        json=golden("analyze-request.json"),
        headers={"Authorization": "Bearer wrong-token-0123456789abcdefghijklmnop"},
    )
    assert_problem(response, 401, "unauthenticated")
    assert fake.received == []


def test_duplicate_authorization_headers_are_rejected(client: TestClient) -> None:
    value = f"Bearer {TOKEN}"
    response = client.get("/v1/detectors", headers=[("Authorization", value)] * 2)
    assert_problem(response, 401, "unauthenticated")


@pytest.mark.parametrize(
    "value", [f"Bearer {TOKEN}", f"bearer {TOKEN}", f"BEARER {TOKEN}", f"Bearer   {TOKEN}"]
)
def test_valid_token_is_accepted(client: TestClient, value: str) -> None:
    response = client.get("/v1/detectors", headers={"Authorization": value})
    assert response.status_code == 200


def test_only_the_v1_prefix_is_protected(client: TestClient) -> None:
    assert client.get("/health/live").status_code == 200
    assert_problem(client.get("/v1x"), 404, "not_found")
