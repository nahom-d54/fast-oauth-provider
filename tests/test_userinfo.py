"""Tests for GET/POST /oauth2/userinfo."""

from __future__ import annotations

import pytest
from urllib.parse import urlparse, parse_qs

from .conftest import (
    create_public_client,
    make_pkce_pair,
    TEST_USER_ID,
)


async def get_access_token_for_scope(http_client, adapter, scope="openid"):
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    auth_resp = await http_client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://testserver/callback",
            "scope": scope,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )

    qs = parse_qs(urlparse(auth_resp.headers["location"]).query)
    code = qs["code"][0]

    token_resp = await http_client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    return token_resp.json()["access_token"]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_userinfo_requires_bearer_token(client):
    resp = await client.get("/oauth2/userinfo")
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_userinfo_invalid_token(client):
    resp = await client.get(
        "/oauth2/userinfo",
        headers={"Authorization": "Bearer totally-invalid-token"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_userinfo_returns_sub(client, adapter):
    """Valid access token → sub in userinfo."""
    access_token = await get_access_token_for_scope(client, adapter, "openid")
    resp = await client.get(
        "/oauth2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "sub" in body


@pytest.mark.asyncio
async def test_userinfo_post_also_works(client, adapter):
    """POST to /oauth2/userinfo is also valid."""
    access_token = await get_access_token_for_scope(client, adapter, "openid")
    resp = await client.post(
        "/oauth2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200
    assert "sub" in resp.json()


@pytest.mark.asyncio
async def test_userinfo_sub_is_user_id(client, adapter):
    """For public subject_type, sub should equal TEST_USER_ID."""
    access_token = await get_access_token_for_scope(client, adapter, "openid")
    resp = await client.get(
        "/oauth2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert resp.status_code == 200
    body = resp.json()
    # Public subject_type → sub == user_id
    assert body["sub"] == TEST_USER_ID


@pytest.mark.asyncio
async def test_userinfo_custom_claims_hook(adapter, options, private_key, public_key):
    """custom_userinfo_claims hook injects extra claims."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient
    from fastapi_oauth_provider.provider import oauth_provider
    from tests.conftest import make_get_current_user, make_get_current_session

    async def custom_claims(user_id, scopes, client_id):
        return {"email": "test@example.com", "custom_field": "hello"}

    enriched_options = options.model_copy(
        update={"custom_userinfo_claims": custom_claims}
    )
    app = FastAPI()
    router = oauth_provider(
        options=enriched_options,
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
        access_token = await get_access_token_for_scope(ac, adapter, "openid")
        resp = await ac.get(
            "/oauth2/userinfo", headers={"Authorization": f"Bearer {access_token}"}
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body.get("email") == "test@example.com"
    assert body.get("custom_field") == "hello"
