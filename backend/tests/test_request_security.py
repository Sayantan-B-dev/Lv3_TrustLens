from __future__ import annotations

from fastapi.testclient import TestClient
from starlette.requests import Request

from trustlens.config import Settings
from trustlens.db import database
from trustlens.security.ratelimit import allow_request, client_ip


def make_request(peer: str, headers: dict[str, str]) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": [(key.lower().encode(), value.encode()) for key, value in headers.items()],
            "client": (peer, 1234),
            "server": ("testserver", 80),
            "scheme": "http",
        }
    )


def test_cross_origin_mutation_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/investigations",
        json={"input": "https://example.com", "mode": "manual"},
        headers={"Origin": "https://evil.example"},
    )
    assert response.status_code == 403
    assert "Cross-origin" in response.json()["error"]["message"]


def test_allowed_and_absent_origins_are_accepted(client: TestClient) -> None:
    allowed = client.post(
        "/api/v1/investigations",
        json={"input": "https://example.com", "mode": "manual"},
        headers={"Origin": "http://localhost:3000"},
    )
    assert allowed.status_code == 202

    absent = client.post(
        "/api/v1/investigations",
        json={"input": "https://example.com", "mode": "manual"},
    )
    assert absent.status_code == 202


def test_cross_origin_get_is_not_blocked(client: TestClient) -> None:
    response = client.get("/api/v1/meta", headers={"Origin": "https://evil.example"})
    assert response.status_code == 200


def test_rate_limit_is_shared_and_bounded(client: TestClient) -> None:
    assert allow_request(database, "test:key", 2) == (True, 0)
    assert allow_request(database, "test:key", 2) == (True, 0)
    allowed, retry_after = allow_request(database, "test:key", 2)
    assert allowed is False
    assert retry_after >= 1
    assert allow_request(database, "test:other", 2)[0] is True


def test_client_ip_ignores_forwarded_header_by_default() -> None:
    settings = Settings(_env_file=None, trust_forwarded_for=False)
    request = make_request("198.51.100.7", {"x-forwarded-for": "203.0.113.9"})
    assert client_ip(request, settings) == "198.51.100.7"


def test_client_ip_uses_forwarded_header_from_trusted_proxy() -> None:
    settings = Settings(
        _env_file=None,
        trust_forwarded_for=True,
        trusted_proxy_ips="10.0.0.1",
    )
    request = make_request("10.0.0.1", {"x-forwarded-for": "203.0.113.9"})
    assert client_ip(request, settings) == "203.0.113.9"


def test_client_ip_ignores_forwarded_header_from_untrusted_peer() -> None:
    settings = Settings(
        _env_file=None,
        trust_forwarded_for=True,
        trusted_proxy_ips="10.0.0.1",
    )
    request = make_request("198.51.100.7", {"x-forwarded-for": "203.0.113.9"})
    assert client_ip(request, settings) == "198.51.100.7"


def test_client_ip_accepts_wildcard_trusted_proxy() -> None:
    settings = Settings(
        _env_file=None,
        trust_forwarded_for=True,
        trusted_proxy_ips="*",
    )
    request = make_request("10.0.0.1", {"x-real-ip": "203.0.113.9"})
    assert client_ip(request, settings) == "203.0.113.9"
