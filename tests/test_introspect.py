"""Tests for POST /oauth2/introspect."""

from __future__ import annotations

import base64
import pytest
from urllib.parse import urlparse, parse_qs

from .conftest import (
    create_confidential_client,
    create_public_client,
    make_pkce_pair,
)


def basic_auth_header(client_id: str, client_secret: str) -> str:
    creds = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    return f"Basic {creds}"


async def get_access_token(http_client, adapter, scope="openid"):
    """Helper: create a client, do auth code flow, return access_token."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    resp = await http_client.get(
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
    qs = parse_qs(urlparse(resp.headers["location"]).query)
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
    return token_resp.json()["access_token"], client_id, rec


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_introspect_valid_access_token(client, adapter):
    """Valid access token → active=True."""
    access_token, client_id, rec = await get_access_token(client, adapter)
    # We need to auth as a confidential client to introspect
    conf = await create_confidential_client(adapter)

    resp = await client.post(
        "/oauth2/introspect",
        data={"token": access_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["active"] is True
    assert "client_id" in body
    assert "token_type" in body


@pytest.mark.asyncio
async def test_introspect_invalid_token_returns_inactive(client, adapter):
    """Random token → active=False."""
    conf = await create_confidential_client(adapter)
    resp = await client.post(
        "/oauth2/introspect",
        data={"token": "totally-invalid-token-xyz"},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["active"] is False


@pytest.mark.asyncio
async def test_introspect_requires_auth(client, adapter):
    """Missing auth → 401 or 400."""
    resp = await client.post("/oauth2/introspect", data={"token": "abc"})
    assert resp.status_code in (400, 401)


@pytest.mark.asyncio
async def test_introspect_missing_token_param(client, adapter):
    """Missing token param → 400."""
    conf = await create_confidential_client(adapter)
    resp = await client.post(
        "/oauth2/introspect",
        data={},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_introspect_token_contains_scope(client, adapter):
    """Introspect response includes scope field."""
    access_token, client_id, rec = await get_access_token(
        client, adapter, scope="openid profile"
    )
    conf = await create_confidential_client(adapter)

    resp = await client.post(
        "/oauth2/introspect",
        data={"token": access_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "scope" in body


@pytest.mark.asyncio
async def test_introspect_token_contains_sub(client, adapter):
    """Introspect response includes sub for user tokens."""
    access_token, _cid, _rec = await get_access_token(client, adapter)
    conf = await create_confidential_client(adapter)

    resp = await client.post(
        "/oauth2/introspect",
        data={"token": access_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "sub" in body
