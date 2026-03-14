"""Tests for MCP (Model Context Protocol) support."""

from __future__ import annotations

import time
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from fastapi_oauth_provider.endpoints.mcp import (
    get_protected_resource_metadata,
    make_protected_resource_metadata_router,
    verify_access_token_for_resource,
)
from fastapi_oauth_provider.jwt_utils import create_jwt, generate_rsa_key_pair

# ---------------------------------------------------------------------------
# Tests for get_protected_resource_metadata
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_protected_resource_metadata_fields():
    meta = await get_protected_resource_metadata(
        resource_url="https://api.example.com",
        auth_server_url="https://auth.example.com",
    )
    assert meta.resource == "https://api.example.com"
    assert "https://auth.example.com" in (meta.authorization_servers or [])
    assert "header" in (meta.bearer_methods_supported or [])


@pytest.mark.asyncio
async def test_protected_resource_metadata_overrides():
    meta = await get_protected_resource_metadata(
        resource_url="https://api.example.com",
        auth_server_url="https://auth.example.com",
        overrides={"scopes_supported": ["read", "write"]},
    )
    assert meta.scopes_supported == ["read", "write"]


# ---------------------------------------------------------------------------
# Tests for make_protected_resource_metadata_router
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_protected_resource_metadata_endpoint():
    app = FastAPI()
    router = make_protected_resource_metadata_router(
        resource_url="https://api.example.com",
        auth_server_url="https://auth.example.com",
    )
    app.include_router(router)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://api.example.com"
    ) as ac:
        resp = await ac.get("/.well-known/oauth-protected-resource")

    assert resp.status_code == 200
    body = resp.json()
    assert body["resource"] == "https://api.example.com"
    assert "https://auth.example.com" in body["authorization_servers"]


# ---------------------------------------------------------------------------
# Tests for verify_access_token_for_resource
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_verify_token_valid():
    priv, pub = generate_rsa_key_pair()
    claims = {
        "sub": "user-1",
        "iss": "https://auth.example.com",
        "aud": "https://api.example.com",
        "scope": "read write",
        "exp": int(time.time()) + 300,
    }
    token = create_jwt(claims, priv, "RS256")

    result = await verify_access_token_for_resource(
        token=token,
        jwks_url="https://auth.example.com/.well-known/jwks.json",
        audience="https://api.example.com",
        issuer="https://auth.example.com",
        public_key=pub,
    )
    assert result["sub"] == "user-1"


@pytest.mark.asyncio
async def test_verify_token_missing():
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        await verify_access_token_for_resource(
            token=None,
            jwks_url="https://auth.example.com/jwks",
            audience="https://api.example.com",
            issuer="https://auth.example.com",
            public_key="some-key",
        )
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_verify_token_invalid_signature():
    from fastapi import HTTPException

    _priv, _pub = generate_rsa_key_pair()
    _, wrong_pub = generate_rsa_key_pair()
    claims = {
        "sub": "user-1",
        "iss": "https://auth.example.com",
        "aud": "https://api.example.com",
        "scope": "read",
        "exp": int(time.time()) + 300,
    }
    token = create_jwt(claims, _priv, "RS256")

    with pytest.raises(HTTPException) as exc_info:
        await verify_access_token_for_resource(
            token=token,
            jwks_url="https://auth.example.com/jwks",
            audience="https://api.example.com",
            issuer="https://auth.example.com",
            public_key=wrong_pub,
        )
    assert exc_info.value.status_code == 401


@pytest.mark.asyncio
async def test_verify_token_missing_scope():
    from fastapi import HTTPException

    priv, pub = generate_rsa_key_pair()
    claims = {
        "sub": "user-1",
        "iss": "https://auth.example.com",
        "aud": "https://api.example.com",
        "scope": "read",
        "exp": int(time.time()) + 300,
    }
    token = create_jwt(claims, priv, "RS256")

    with pytest.raises(HTTPException) as exc_info:
        await verify_access_token_for_resource(
            token=token,
            jwks_url="https://auth.example.com/jwks",
            audience="https://api.example.com",
            issuer="https://auth.example.com",
            scopes=["read", "write"],
            public_key=pub,
        )
    assert exc_info.value.status_code == 403


@pytest.mark.asyncio
async def test_verify_token_no_public_key():
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        await verify_access_token_for_resource(
            token="some.jwt.token",
            jwks_url="https://auth.example.com/jwks",
            audience="https://api.example.com",
            issuer="https://auth.example.com",
            public_key=None,
        )
    assert exc_info.value.status_code == 401


# ---------------------------------------------------------------------------
# Tests for metadata endpoint on the OAuth provider
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_well_known_oauth_as(client):
    """/.well-known/oauth-authorization-server returns valid metadata."""
    resp = await client.get("/.well-known/oauth-authorization-server")
    assert resp.status_code == 200
    body = resp.json()
    assert "issuer" in body
    assert "authorization_endpoint" in body
    assert "token_endpoint" in body
    assert "jwks_uri" in body


@pytest.mark.asyncio
async def test_well_known_openid_configuration(client):
    """/.well-known/openid-configuration returns valid OIDC metadata."""
    resp = await client.get("/.well-known/openid-configuration")
    assert resp.status_code == 200
    body = resp.json()
    assert "issuer" in body
    assert "userinfo_endpoint" in body
    assert "id_token_signing_alg_values_supported" in body


@pytest.mark.asyncio
async def test_jwks_endpoint(client):
    """JWKS endpoint returns keys."""
    resp = await client.get("/jwks")  # default jwks_path is /jwks
    assert resp.status_code == 200
    body = resp.json()
    assert "keys" in body
    assert len(body["keys"]) > 0
