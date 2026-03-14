"""Tests for POST /oauth2/register (RFC 7591 Dynamic Client Registration)."""

from __future__ import annotations

import pytest

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_register_confidential_client(client):
    """Basic confidential client registration."""
    resp = await client.post(
        "/oauth2/register",
        json={
            "redirect_uris": ["https://example.com/callback"],
            "client_name": "My Test App",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert "client_id" in body
    assert "client_secret" in body
    assert body["client_secret_expires_at"] == 0  # no expiry set in options
    assert "authorization_code" in body["grant_types"]


@pytest.mark.asyncio
async def test_register_public_client(client):
    """Public client registration (no secret)."""
    resp = await client.post(
        "/oauth2/register",
        json={
            "redirect_uris": ["https://app.example.com/callback"],
            "client_name": "My Public App",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert "client_id" in body
    assert "client_secret" not in body or body.get("client_secret") is None


@pytest.mark.asyncio
async def test_register_returns_redirect_uris(client):
    """Response includes the registered redirect_uris."""
    uris = ["https://app.example.com/cb1", "https://app.example.com/cb2"]
    resp = await client.post(
        "/oauth2/register",
        json={
            "redirect_uris": uris,
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["redirect_uris"] == uris


@pytest.mark.asyncio
async def test_register_client_id_is_unique(client):
    """Two registrations produce different client_ids."""
    r1 = await client.post(
        "/oauth2/register", json={"redirect_uris": ["https://a.com/cb"]}
    )
    r2 = await client.post(
        "/oauth2/register", json={"redirect_uris": ["https://b.com/cb"]}
    )
    assert r1.status_code == 201
    assert r2.status_code == 201
    assert r1.json()["client_id"] != r2.json()["client_id"]


@pytest.mark.asyncio
async def test_register_disabled_returns_403(adapter, options, private_key, public_key):
    """When allow_dynamic_client_registration=False → 403."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from fastapi_oauth_provider.provider import oauth_provider
    from tests.conftest import make_get_current_user, make_get_current_session

    restricted_options = options.model_copy(
        update={"allow_dynamic_client_registration": False}
    )
    app = FastAPI()
    router = oauth_provider(
        options=restricted_options,
        adapter=adapter,
        get_current_user=make_get_current_user(),
        get_current_session=make_get_current_session(),
        private_key=private_key,
        public_key=public_key,
    )
    app.include_router(router)
    for h in app.router.on_startup:
        await h()

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as ac:
        resp = await ac.post(
            "/oauth2/register", json={"redirect_uris": ["https://x.com/cb"]}
        )
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_register_client_name_stored(client, adapter):
    """The registered client_name is persisted."""
    resp = await client.post(
        "/oauth2/register",
        json={
            "redirect_uris": ["https://example.com/cb"],
            "client_name": "Fancy App",
        },
    )
    assert resp.status_code == 201
    client_id = resp.json()["client_id"]
    stored = await adapter.find_client(client_id)
    assert stored is not None
    assert stored.name == "Fancy App"
