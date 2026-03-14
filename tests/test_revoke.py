"""Tests for POST /oauth2/revoke."""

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


async def get_tokens(http_client, adapter, scope="openid offline_access"):
    """Returns (access_token, refresh_token, client_id, conf_client_rec)."""
    verifier, challenge = make_pkce_pair()
    pub = await create_public_client(adapter, skip_consent=True)
    pub_id = pub["client_id"]

    resp = await http_client.get(
        "/oauth2/authorize",
        params={
            "response_type": "code",
            "client_id": pub_id,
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
            "client_id": pub_id,
            "code_verifier": verifier,
        },
    )
    body = token_resp.json()
    conf = await create_confidential_client(adapter)
    return body.get("access_token"), body.get("refresh_token"), pub_id, conf


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_revoke_access_token(client, adapter):
    """Revoking an access token → subsequent introspect returns inactive."""
    access_token, _, pub_id, conf = await get_tokens(client, adapter, scope="openid")

    # Revoke
    resp = await client.post(
        "/oauth2/revoke",
        data={"token": access_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200

    # Introspect should now return inactive
    intr = await client.post(
        "/oauth2/introspect",
        data={"token": access_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert intr.json()["active"] is False


@pytest.mark.asyncio
async def test_revoke_refresh_token(client, adapter):
    """Revoking a refresh token → subsequent use returns 400."""
    _, refresh_token, pub_id, conf = await get_tokens(client, adapter)
    assert refresh_token is not None

    resp = await client.post(
        "/oauth2/revoke",
        data={"token": refresh_token},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200

    # Attempt to use revoked refresh token
    r2 = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": pub_id,
        },
    )
    assert r2.status_code == 400


@pytest.mark.asyncio
async def test_revoke_unknown_token_still_200(client, adapter):
    """RFC7009: revoke of unknown token should still return 200."""
    conf = await create_confidential_client(adapter)
    resp = await client.post(
        "/oauth2/revoke",
        data={"token": "no-such-token"},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_revoke_requires_auth(client):
    resp = await client.post("/oauth2/revoke", data={"token": "xyz"})
    assert resp.status_code in (400, 401)


@pytest.mark.asyncio
async def test_revoke_missing_token(client, adapter):
    conf = await create_confidential_client(adapter)
    resp = await client.post(
        "/oauth2/revoke",
        data={},
        headers={
            "Authorization": basic_auth_header(conf["client_id"], conf["raw_secret"])
        },
    )
    assert resp.status_code == 400
