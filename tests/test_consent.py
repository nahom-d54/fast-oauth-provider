"""Tests for POST /oauth2/consent and consent management endpoints."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from fastapi_oauth_provider.provider import oauth_provider
from .conftest import (
    create_public_client,
    make_pkce_pair,
    make_get_current_user,
    make_get_current_session,
)

# ---------------------------------------------------------------------------
# Tests for consent endpoint (POST /oauth2/consent)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_consent_endpoint_exists(client):
    """POST /oauth2/consent without q param → 400 or similar, not 404/405."""
    resp = await client.post("/oauth2/consent", json={})
    assert resp.status_code != 404
    assert resp.status_code != 405


# ---------------------------------------------------------------------------
# Tests for consent management endpoints
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_consent_not_found(client, adapter):
    """GET /oauth2/get-consent for non-existent consent → 404."""
    resp = await client.get("/oauth2/get-consent", params={"client_id": "non-existent"})
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_consent_creates_record(client, adapter):
    """POST /oauth2/update-consent creates consent record."""
    rec = await create_public_client(adapter)
    client_id = rec["client_id"]

    resp = await client.post(
        "/oauth2/update-consent",
        json={
            "client_id": client_id,
            "scopes": ["openid", "profile"],
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["client_id"] == client_id
    assert "openid" in body["scopes"]
    assert "profile" in body["scopes"]


@pytest.mark.asyncio
async def test_get_consent_after_update(client, adapter):
    """After updating consent, GET /oauth2/get-consent returns it."""
    rec = await create_public_client(adapter)
    client_id = rec["client_id"]

    await client.post(
        "/oauth2/update-consent",
        json={
            "client_id": client_id,
            "scopes": ["openid"],
        },
    )

    resp = await client.get("/oauth2/get-consent", params={"client_id": client_id})
    assert resp.status_code == 200
    body = resp.json()
    assert body["client_id"] == client_id
    assert "openid" in body["scopes"]


@pytest.mark.asyncio
async def test_get_consents_returns_list(client, adapter):
    """GET /oauth2/get-consents returns list of consents for user."""
    rec1 = await create_public_client(adapter)
    rec2 = await create_public_client(adapter)

    await client.post(
        "/oauth2/update-consent",
        json={"client_id": rec1["client_id"], "scopes": ["openid"]},
    )
    await client.post(
        "/oauth2/update-consent",
        json={"client_id": rec2["client_id"], "scopes": ["openid", "email"]},
    )

    resp = await client.get("/oauth2/get-consents")
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, list)
    assert len(body) >= 2


@pytest.mark.asyncio
async def test_delete_consent_by_client_id(client, adapter):
    """POST /oauth2/delete-consent removes the consent."""
    rec = await create_public_client(adapter)
    client_id = rec["client_id"]

    await client.post(
        "/oauth2/update-consent", json={"client_id": client_id, "scopes": ["openid"]}
    )

    # Delete it
    del_resp = await client.post(
        "/oauth2/delete-consent", json={"client_id": client_id}
    )
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True

    # Should now be gone
    get_resp = await client.get("/oauth2/get-consent", params={"client_id": client_id})
    assert get_resp.status_code == 404


@pytest.mark.asyncio
async def test_consent_with_prior_grants_skips_redirect(client, adapter):
    """If user has prior consent covering all scopes, authorize skips consent redirect."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=False)
    client_id = rec["client_id"]

    # Pre-grant consent
    await client.post(
        "/oauth2/update-consent",
        json={
            "client_id": client_id,
            "scopes": ["openid", "profile"],
        },
    )

    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://testserver/callback",
            "scope": "openid profile",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )

    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    # Should have been issued a code (not redirected to consent)
    assert "code=" in location
    assert "testserver/callback" in location


@pytest.mark.asyncio
async def test_update_consent_requires_auth(adapter, options, private_key, public_key):
    """Unauthenticated request to /oauth2/update-consent → 401."""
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
            "/oauth2/update-consent", json={"client_id": "any", "scopes": []}
        )
    assert resp.status_code == 401
