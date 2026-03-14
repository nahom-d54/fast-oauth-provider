"""Tests for client management endpoints."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from fastapi_oauth_provider.provider import oauth_provider
from .conftest import (
    create_confidential_client,
    make_get_current_user,
    make_get_current_session,
)

# ---------------------------------------------------------------------------
# Tests for /oauth2/create-client (user endpoint)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_client_returns_201(client):
    resp = await client.post(
        "/oauth2/create-client",
        json={
            "name": "My App",
            "redirect_uris": ["https://myapp.com/cb"],
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert "client_id" in body
    assert body["name"] == "My App"


@pytest.mark.asyncio
async def test_create_client_requires_auth(adapter, options, private_key, public_key):
    app = FastAPI()
    router = oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=make_get_current_user(None),
        get_current_session=make_get_current_session(None),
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
            "/oauth2/create-client", json={"name": "x", "redirect_uris": []}
        )
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Tests for /oauth2/get-client
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_client_owned(client, adapter):
    resp = await client.post(
        "/oauth2/create-client",
        json={
            "name": "Owned App",
            "redirect_uris": ["https://owned.com/cb"],
        },
    )
    assert resp.status_code == 201
    client_id = resp.json()["client_id"]

    get_resp = await client.get("/oauth2/get-client", params={"client_id": client_id})
    assert get_resp.status_code == 200
    assert get_resp.json()["client_id"] == client_id


@pytest.mark.asyncio
async def test_get_client_not_found(client):
    resp = await client.get("/oauth2/get-client", params={"client_id": "ghost-client"})
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_get_client_other_user_forbidden(
    adapter, options, private_key, public_key
):
    """User B cannot get User A's client."""
    # Create client as user A (TEST_USER_ID)
    app_a = FastAPI()
    router_a = oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=make_get_current_user("user-a"),
        get_current_session=make_get_current_session("user-a"),
        private_key=private_key,
        public_key=public_key,
    )
    app_a.include_router(router_a)
    for h in app_a.router.on_startup:
        await h()

    async with AsyncClient(
        transport=ASGITransport(app=app_a), base_url="http://testserver"
    ) as ac_a:
        r = await ac_a.post(
            "/oauth2/create-client", json={"name": "A App", "redirect_uris": []}
        )
    client_id = r.json()["client_id"]

    # Try to get it as user B
    app_b = FastAPI()
    router_b = oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=make_get_current_user("user-b"),
        get_current_session=make_get_current_session("user-b"),
        private_key=private_key,
        public_key=public_key,
    )
    app_b.include_router(router_b)
    for h in app_b.router.on_startup:
        await h()

    async with AsyncClient(
        transport=ASGITransport(app=app_b), base_url="http://testserver"
    ) as ac_b:
        resp = await ac_b.get("/oauth2/get-client", params={"client_id": client_id})
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Tests for /oauth2/get-clients
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_clients_lists_owned(client):
    await client.post(
        "/oauth2/create-client", json={"name": "App 1", "redirect_uris": []}
    )
    await client.post(
        "/oauth2/create-client", json={"name": "App 2", "redirect_uris": []}
    )

    resp = await client.get("/oauth2/get-clients")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    names = [c["name"] for c in body]
    assert "App 1" in names
    assert "App 2" in names


# ---------------------------------------------------------------------------
# Tests for /oauth2/public-client (no auth)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_public_client_endpoint(client, adapter):
    rec = await create_confidential_client(adapter, **{"name": "Public Visible"})
    resp = await client.get(
        "/oauth2/public-client", params={"client_id": rec["client_id"]}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["client_id"] == rec["client_id"]
    assert "client_secret" not in body


@pytest.mark.asyncio
async def test_public_client_not_found(client):
    resp = await client.get("/oauth2/public-client", params={"client_id": "ghost"})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Tests for /oauth2/update-client (user endpoint)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_update_client_name(client):
    r = await client.post(
        "/oauth2/create-client", json={"name": "Before", "redirect_uris": []}
    )
    client_id = r.json()["client_id"]

    resp = await client.post(
        "/oauth2/update-client",
        params={"client_id": client_id},
        json={"name": "After"},
    )
    assert resp.status_code == 200
    assert resp.json()["name"] == "After"


# ---------------------------------------------------------------------------
# Tests for /oauth2/delete-client
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_client(client, adapter):
    r = await client.post(
        "/oauth2/create-client", json={"name": "To Delete", "redirect_uris": []}
    )
    client_id = r.json()["client_id"]

    del_resp = await client.post(
        "/oauth2/delete-client", params={"client_id": client_id}
    )
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    # Should be gone
    get_resp = await client.get("/oauth2/get-client", params={"client_id": client_id})
    assert get_resp.status_code == 404


# ---------------------------------------------------------------------------
# Tests for /oauth2/client/rotate-secret
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rotate_secret(client):
    r = await client.post(
        "/oauth2/create-client", json={"name": "Rotatable", "redirect_uris": []}
    )
    client_id = r.json()["client_id"]

    resp = await client.post(
        "/oauth2/client/rotate-secret", params={"client_id": client_id}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "client_secret" in body
    assert len(body["client_secret"]) > 10
