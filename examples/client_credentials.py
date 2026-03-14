"""
client_credentials.py — Machine-to-machine (M2M) OAuth 2.1 flow.

The client_credentials grant is designed for server-to-server communication
where there is no human user.  A service authenticates directly with its
client_id + client_secret and receives an access token.

This file demonstrates:
  1. Spinning up the authorization server (same app as main.py)
  2. Creating a confidential client programmatically via the adapter
  3. Obtaining an access token via POST /oauth2/token (client_credentials)
  4. Introspecting the token via POST /oauth2/introspect
  5. Revoking the token via POST /oauth2/revoke

The walkthrough at the bottom can be run as a standalone script:

    uv run python -m examples.client_credentials

Or import `app` and mount it normally:

    uv run uvicorn examples.client_credentials:app --reload --port 8002
"""

from __future__ import annotations

import asyncio
import base64
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, HTTPException, Request

from fastapi_oauth_provider import (
    OAuthOptions,
    create_all_tables,
    make_sqlite_adapter,
    oauth_provider,
)
from fastapi_oauth_provider.crypto import hash_client_secret

# ---------------------------------------------------------------------------
# Storage + options
# ---------------------------------------------------------------------------
adapter, engine = make_sqlite_adapter("sqlite+aiosqlite:///./m2m_example.db")


# For M2M flows get_current_user / get_current_session are still required by
# the factory signature but are never called for client_credentials requests.
async def get_current_user(request: Request) -> str:
    raise HTTPException(status_code=401, detail="Not authenticated")


async def get_current_session(request: Request) -> None:
    raise HTTPException(status_code=401, detail="Not authenticated")


options = OAuthOptions(
    login_page="/login",
    consent_page="/consent",
    scopes=["openid", "api:read", "api:write"],
    # M2M tokens typically use shorter lifetimes
    m2m_access_token_expires_in=3600,
    issuer=os.getenv("OAUTH_ISSUER", "http://localhost:8002"),
)


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(engine)
    yield
    await engine.dispose()


app = FastAPI(title="M2M Client Credentials Example", lifespan=lifespan)
app.include_router(
    oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=get_current_user,
        get_current_session=get_current_session,
    )
)


# ---------------------------------------------------------------------------
# Helper — create a confidential client directly via the adapter
# ---------------------------------------------------------------------------
async def create_m2m_client(
    client_id: str | None = None,
    raw_secret: str | None = None,
    scopes: list[str] | None = None,
    name: str = "My M2M Service",
) -> dict[str, Any]:
    """
    Create a confidential client suitable for the client_credentials grant.

    Returns a dict with {"client_id": str, "raw_secret": str} — store the
    raw_secret somewhere safe; it is NOT recoverable after this point.
    """
    import secrets as _secrets

    client_id = client_id or f"m2m-{uuid.uuid4().hex[:8]}"
    raw_secret = raw_secret or _secrets.token_urlsafe(32)
    scopes = scopes or ["api:read", "api:write"]

    await adapter.create_client(
        {
            "client_id": client_id,
            # Store the argon2id hash — never the raw secret
            "client_secret": hash_client_secret(raw_secret),
            "name": name,
            "redirect_uris": [],
            "scopes": scopes,
            # client_credentials only — no authorization_code needed
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "client_secret_basic",
            "public": False,
            "skip_consent": True,
            "require_pkce": False,
            "disabled": False,
        }
    )

    return {"client_id": client_id, "raw_secret": raw_secret}


# ---------------------------------------------------------------------------
# Walkthrough — run as a standalone script
# ---------------------------------------------------------------------------
async def walkthrough() -> None:
    """
    End-to-end M2M demonstration using httpx against a live server.

    Starts the server as an ASGI app (no network required), then:
      1. Creates a confidential client
      2. Requests a token via client_credentials
      3. Introspects the token
      4. Revokes the token
      5. Confirms the token is inactive after revocation
    """
    # Ensure tables exist before using the adapter directly
    await create_all_tables(engine)

    # 1. Create a client
    print("─" * 60)
    print("Step 1: Create a confidential M2M client")
    creds = await create_m2m_client(
        client_id="my-service",
        raw_secret="super-secret-value-32-chars-min!!",
        scopes=["api:read", "api:write"],
    )
    client_id = creds["client_id"]
    raw_secret = creds["raw_secret"]
    print(f"  client_id  : {client_id}")
    print(f"  raw_secret : {raw_secret}")

    # Use httpx with ASGITransport — no network socket needed
    from httpx import ASGITransport

    # Fire startup handlers (required when not going through a real server)
    for handler in app.router.on_startup:
        await handler()

    async with httpx.AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://localhost:8002",
    ) as client:

        # 2. Request a token
        # The client authenticates using HTTP Basic Auth (client_secret_basic):
        #   Authorization: Basic base64(client_id:client_secret)
        print("\nStep 2: Request an access token (client_credentials grant)")
        basic = base64.b64encode(f"{client_id}:{raw_secret}".encode()).decode()
        resp = await client.post(
            "/oauth2/token",
            data={
                "grant_type": "client_credentials",
                "scope": "api:read api:write",
            },
            headers={"Authorization": f"Basic {basic}"},
        )
        assert resp.status_code == 200, f"Token request failed: {resp.text}"
        token_data: dict[str, Any] = resp.json()
        access_token: str = token_data["access_token"]
        print(f"  access_token : {access_token[:40]}…")
        print(f"  token_type   : {token_data['token_type']}")
        print(f"  expires_in   : {token_data['expires_in']}s")
        print(f"  scope        : {token_data.get('scope')}")

        # 3. Introspect
        print("\nStep 3: Introspect the token")
        resp = await client.post(
            "/oauth2/introspect",
            data={"token": access_token},
            headers={"Authorization": f"Basic {basic}"},
        )
        assert resp.status_code == 200, f"Introspect failed: {resp.text}"
        intro: dict[str, Any] = resp.json()
        print(f"  active     : {intro['active']}")
        print(f"  client_id  : {intro.get('client_id')}")
        print(f"  scope      : {intro.get('scope')}")
        print(f"  token_type : {intro.get('token_type')}")

        # 4. Revoke
        print("\nStep 4: Revoke the token")
        resp = await client.post(
            "/oauth2/revoke",
            data={"token": access_token},
            headers={"Authorization": f"Basic {basic}"},
        )
        # RFC 7009: revoke always returns 200 even for unknown tokens
        assert resp.status_code == 200, f"Revoke failed: {resp.text}"
        print("  Revoked successfully (HTTP 200)")

        # 5. Confirm inactive
        print("\nStep 5: Introspect again — should be inactive")
        resp = await client.post(
            "/oauth2/introspect",
            data={"token": access_token},
            headers={"Authorization": f"Basic {basic}"},
        )
        intro = resp.json()
        print(f"  active : {intro['active']}")
        assert intro["active"] is False, "Token should be inactive after revocation!"

    print("\n" + "─" * 60)
    print("Walkthrough complete.")


if __name__ == "__main__":
    # Run the walkthrough demo
    asyncio.run(walkthrough())
