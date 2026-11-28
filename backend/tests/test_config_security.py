from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from trustlens.config import (
    DEFAULT_SESSION_SECRET,
    Settings,
    get_settings,
    production_config_errors,
)
from trustlens.main import create_app


def prod_settings(**overrides) -> Settings:
    values = {
        "_env_file": None,
        "environment": "production",
        "session_secret": "x" * 48,
        "cookie_secure": True,
        "anonymous_access_enabled": False,
        "frontend_url": "https://app.example.com",
        "cors_origins": "https://app.example.com",
        "mongodb_url": "mongomock://local",
        "worker_enabled": False,
    }
    values.update(overrides)
    return Settings(**values)


def test_production_rejects_default_session_secret() -> None:
    errors = production_config_errors(prod_settings(session_secret=DEFAULT_SESSION_SECRET))
    assert any("SESSION_SECRET" in error for error in errors)


def test_production_requires_secure_cookies() -> None:
    errors = production_config_errors(prod_settings(cookie_secure=False))
    assert any("COOKIE_SECURE" in error for error in errors)


def test_production_requires_explicit_anonymous_policy() -> None:
    settings = Settings(
        _env_file=None,
        environment="production",
        session_secret="x" * 48,
        cookie_secure=True,
        frontend_url="https://app.example.com",
        cors_origins="https://app.example.com",
        mongodb_url="mongomock://local",
        worker_enabled=False,
    )
    errors = production_config_errors(settings)
    assert any("ANONYMOUS_ACCESS_ENABLED" in error for error in errors)


def test_create_app_refuses_unsafe_production_settings() -> None:
    with pytest.raises(RuntimeError, match="Unsafe production configuration"):
        create_app(prod_settings(session_secret=DEFAULT_SESSION_SECRET))


def test_production_hides_docs_and_debug_endpoint() -> None:
    settings = prod_settings()
    app = create_app(settings)
    assert app.docs_url is None
    assert app.openapi_url is None

    app.dependency_overrides[get_settings] = lambda: settings
    with TestClient(app) as client:
        assert client.get("/api/v1/debug/db").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.get("/docs").status_code == 404


def test_development_keeps_docs_enabled() -> None:
    settings = Settings(_env_file=None, environment="development")
    assert settings.docs_enabled is True
    assert settings.debug_endpoints_enabled is True
