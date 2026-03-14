"""Tests for POST /oauth2/token."""

from __future__ import annotations

import base64
import pytest
from urllib.parse import urlparse, parse_qs

from .conftest import (
    create_confidential_client,
    create_public_client,
    make_pkce_pair,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def basic_auth_header(client_id: str, client_secret: str) -> str:
    creds = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
    return f"Basic {creds}"


async def do_authorize_and_get_code(
    client, client_id, redirect_uri, scope, challenge, state=None
):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if state:
        params["state"] = state
    resp = await client.get("/oauth2/authorize", params=params, follow_redirects=False)
    assert resp.status_code in (
        302,
        307,
    ), f"Expected redirect, got {resp.status_code}: {resp.text}"
    location = resp.headers["location"]
    qs = parse_qs(urlparse(location).query)
    assert "code" in qs, f"No code in redirect: {location}"
    return qs["code"][0]


# ---------------------------------------------------------------------------
# authorization_code grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_token_auth_code_public_client(client, adapter):
    """Public PKCE client exchanges code for access token."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "access_token" in body
    assert body["token_type"] == "Bearer"
    assert "expires_in" in body


@pytest.mark.asyncio
async def test_token_auth_code_issues_id_token_for_openid_scope(client, adapter):
    """openid scope → id_token in response."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "id_token" in body


@pytest.mark.asyncio
async def test_token_auth_code_issues_refresh_token_for_offline_access(client, adapter):
    """offline_access scope → refresh_token in response."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client,
        client_id,
        "http://testserver/callback",
        "openid offline_access",
        challenge,
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert "refresh_token" in body


@pytest.mark.asyncio
async def test_token_auth_code_wrong_verifier(client, adapter):
    """Wrong code_verifier → 400."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": "wrong-verifier-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        },
    )
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_token_auth_code_replay_rejected(client, adapter):
    """Same code used twice → second use must fail."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    # First exchange
    resp1 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert resp1.status_code == 200

    # Second exchange (replay)
    resp2 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert resp2.status_code == 400


@pytest.mark.asyncio
async def test_token_auth_code_confidential_client_basic_auth(client, adapter):
    """Confidential client uses HTTP Basic auth."""
    verifier, challenge = make_pkce_pair()
    rec = await create_confidential_client(
        adapter, skip_consent=True, require_pkce=True
    )
    client_id = rec["client_id"]
    raw_secret = rec["raw_secret"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "code_verifier": verifier,
        },
        headers={"Authorization": basic_auth_header(client_id, raw_secret)},
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_token_auth_code_confidential_client_wrong_secret(client, adapter):
    """Wrong secret → 401."""
    verifier, challenge = make_pkce_pair()
    rec = await create_confidential_client(
        adapter, skip_consent=True, require_pkce=True
    )
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client, client_id, "http://testserver/callback", "openid", challenge
    )

    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "code_verifier": verifier,
        },
        headers={"Authorization": basic_auth_header(client_id, "wrong-secret")},
    )
    assert resp.status_code in (400, 401)


# ---------------------------------------------------------------------------
# client_credentials grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_token_client_credentials(client, adapter):
    """Confidential client can use client_credentials grant."""
    rec = await create_confidential_client(adapter)
    client_id = rec["client_id"]
    raw_secret = rec["raw_secret"]

    resp = await client.post(
        "/oauth2/token",
        data={"grant_type": "client_credentials", "scope": "openid"},
        headers={"Authorization": basic_auth_header(client_id, raw_secret)},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "access_token" in body
    assert body["token_type"] == "Bearer"


@pytest.mark.asyncio
async def test_token_client_credentials_no_auth_rejected(client, adapter):
    """client_credentials without auth → 401."""
    resp = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "phantom",
            "scope": "openid",
        },
    )
    assert resp.status_code in (400, 401)


# ---------------------------------------------------------------------------
# refresh_token grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_token_refresh_token_rotation(client, adapter):
    """Exchanging a refresh token returns a new access+refresh token."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client,
        client_id,
        "http://testserver/callback",
        "openid offline_access",
        challenge,
    )

    r1 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert r1.status_code == 200
    old_rt = r1.json()["refresh_token"]

    r2 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": old_rt,
            "client_id": client_id,
        },
    )
    assert r2.status_code == 200, r2.text
    body = r2.json()
    assert "access_token" in body
    assert "refresh_token" in body
    # New refresh token should differ
    assert body["refresh_token"] != old_rt


@pytest.mark.asyncio
async def test_token_refresh_token_replay_rejected(client, adapter):
    """Using a refresh token after it's been rotated → 400."""
    verifier, challenge = make_pkce_pair()
    rec = await create_public_client(adapter, skip_consent=True)
    client_id = rec["client_id"]

    code = await do_authorize_and_get_code(
        client,
        client_id,
        "http://testserver/callback",
        "openid offline_access",
        challenge,
    )

    r1 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://testserver/callback",
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    old_rt = r1.json()["refresh_token"]

    # Rotate
    await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": old_rt,
            "client_id": client_id,
        },
    )

    # Replay old token
    r3 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": old_rt,
            "client_id": client_id,
        },
    )
    assert r3.status_code == 400


@pytest.mark.asyncio
async def test_token_unsupported_grant_type(client):
    resp = await client.post("/oauth2/token", data={"grant_type": "implicit"})
    assert resp.status_code == 400
