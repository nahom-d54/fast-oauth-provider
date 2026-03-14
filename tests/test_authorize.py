"""Tests for GET /oauth2/authorize."""

from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from fastapi import FastAPI

from fastapi_oauth_provider.provider import oauth_provider
from .conftest import (
    create_confidential_client,
    create_public_client,
    make_get_current_user,
    make_get_current_session,
    make_pkce_pair,
)

# ---------------------------------------------------------------------------
# App fixture with unauthenticated variant
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def app_unauthed(adapter, options, private_key, public_key):
    """App where get_current_user raises (user not logged in)."""
    application = FastAPI()
    router = oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=make_get_current_user(None),
        get_current_session=make_get_current_session(None),
        private_key=private_key,
        public_key=public_key,
    )
    application.include_router(router)
    for handler in application.router.on_startup:
        await handler()
    return application


@pytest_asyncio.fixture
async def client_unauthed(app_unauthed):
    async with AsyncClient(
        transport=ASGITransport(app=app_unauthed), base_url="http://testserver"
    ) as ac:
        yield ac


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_authorize_unknown_client(client):
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": "no-such-client",
            "redirect_uri": "http://testserver/callback",
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_authorize_invalid_response_type(client, adapter):
    rec = await create_confidential_client(adapter)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "token",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_authorize_invalid_redirect_uri(client, adapter):
    rec = await create_confidential_client(adapter)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://evil.example.com/callback",
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_authorize_missing_pkce_on_public_client(client, adapter):
    rec = await create_public_client(adapter)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            # No code_challenge
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_authorize_unauthenticated_redirects_to_login(client_unauthed, adapter):
    """When user is not authenticated, should redirect to login page."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter)
    resp = await client_unauthed.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "testserver/login" in location


@pytest.mark.asyncio
async def test_authorize_skip_consent_issues_code(client, adapter):
    """Authenticated user + skip_consent=True → redirect back with code."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "code=" in location
    assert "testserver/callback" in location


@pytest.mark.asyncio
async def test_authorize_state_preserved(client, adapter):
    """state param must be echoed back in redirect."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "state": "mystate123",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "state=mystate123" in location


@pytest.mark.asyncio
async def test_authorize_prompt_none_unauthenticated(client_unauthed, adapter):
    """prompt=none + unauthenticated → error=login_required redirect."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    resp = await client_unauthed.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "prompt": "none",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "error=login_required" in location


@pytest.mark.asyncio
async def test_authorize_prompt_login_redirects_even_if_authed(client, adapter):
    """prompt=login → always redirect to login page, even when authenticated."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "prompt": "login",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "testserver/login" in location


@pytest.mark.asyncio
async def test_authorize_disabled_client_rejected(client, adapter):
    rec = await create_confidential_client(adapter)
    client_id = rec["client_id"]
    await adapter.update_client(client_id, {"disabled": True})
    verifier, challenge = make_pkce_pair()
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": "http://testserver/callback",
            "scope": "openid",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_authorize_consent_required_redirects_to_consent_page(client, adapter):
    """skip_consent=False without prior consent → redirect to consent page."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=False)
    resp = await client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": rec["client_id"],
            "redirect_uri": "http://testserver/callback",
            "scope": "openid profile",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "testserver/consent" in location
