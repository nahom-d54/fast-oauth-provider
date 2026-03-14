"""
dynamic_registration.py — RFC 7591 Dynamic Client Registration.

Dynamic Client Registration lets third-party applications register themselves
as OAuth clients at runtime, without an administrator creating them manually.
This is commonly used by:

    • Developer platforms (let developers register their apps)
    • Multi-tenant SaaS (each tenant's integration registers its own client)
    • MCP servers that register with an authorization server on first run

This file demonstrates:
  1. Enabling RFC 7591 with allow_dynamic_client_registration=True
  2. Scope allow-listing via client_registration_allowed_scopes
  3. Default scope assignment via client_registration_default_scopes
  4. Client secret expiration via client_registration_client_secret_expiration
  5. Authenticated vs unauthenticated registration modes
  6. The POST /oauth2/register request/response shape
  7. Using the returned credentials immediately for a client_credentials grant

Run:
    uv run uvicorn examples.dynamic_registration:app --reload --port 8004

Then register a client:
    curl -X POST http://localhost:8004/oauth2/register \\
      -H "Content-Type: application/json" \\
      -d '{
        "client_name": "My App",
        "redirect_uris": ["https://myapp.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "scope": "openid profile email"
      }'
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from fastapi_oauth_provider import (
    OAuthOptions,
    create_all_tables,
    make_sqlite_adapter,
    oauth_provider,
)

# ---------------------------------------------------------------------------
# Fake session helpers
# ---------------------------------------------------------------------------
_fake_sessions: dict[str, str] = {"dev-token": "developer-user-1"}


class FakeSession:
    def __init__(self, session_id: str, user_id: str) -> None:
        self.id = session_id
        self.user_id = user_id


async def get_current_user(request: Request) -> str:
    token = request.cookies.get("session_token")
    if not token or token not in _fake_sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return _fake_sessions[token]


async def get_current_session(request: Request) -> FakeSession:
    token = request.cookies.get("session_token")
    if not token or token not in _fake_sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return FakeSession(session_id=token, user_id=_fake_sessions[token])


# ---------------------------------------------------------------------------
# OAuthOptions — dynamic registration configuration
# ---------------------------------------------------------------------------
options = OAuthOptions(
    login_page="/login",
    consent_page="/consent",

    # ── Scopes this authorization server supports ────────────────────────────
    scopes=["openid", "profile", "email", "offline_access", "api:read", "api:write"],

    # ── Dynamic registration ─────────────────────────────────────────────────

    # Master switch: must be True for POST /oauth2/register to work.
    allow_dynamic_client_registration=True,

    # When False (default), POST /oauth2/register requires a valid user session.
    # The registered client is associated with the authenticated user's account.
    #
    # When True, anyone can register a client without logging in first.
    # Use this only for open developer platforms.  Not recommended for
    # multi-tenant SaaS where you want to track client ownership.
    allow_unauthenticated_client_registration=False,

    # Scopes that registered clients are *permitted* to request.
    # Any scope outside this list is stripped from the registration request.
    # If None, all scopes in `scopes` above are allowed.
    client_registration_allowed_scopes=["openid", "profile", "email", "offline_access", "api:read"],

    # Default scopes assigned when the registration request omits the `scope`
    # field entirely.
    # If None, all allowed scopes are granted by default.
    client_registration_default_scopes=["openid", "profile", "email"],

    # Number of seconds until the client_secret expires after registration.
    # None means the secret never expires.
    # Clients with expiring secrets must rotate via /oauth2/client/rotate-secret.
    client_registration_client_secret_expiration=7776000,  # 90 days

    # Standard token lifetimes
    access_token_expires_in=3600,
    refresh_token_expires_in=2592000,

    # RSA key pair (auto-generated if not provided)
    private_key=os.getenv("OAUTH_PRIVATE_KEY"),
    public_key=os.getenv("OAUTH_PUBLIC_KEY"),
    issuer=os.getenv("OAUTH_ISSUER", "http://localhost:8004"),
)

# ---------------------------------------------------------------------------
# Storage + app
# ---------------------------------------------------------------------------
adapter, engine = make_sqlite_adapter("sqlite+aiosqlite:///./dynamic_reg_example.db")


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(engine)
    yield
    await engine.dispose()


app = FastAPI(
    title="Dynamic Client Registration Example",
    description=(
        "Demonstrates RFC 7591 Dynamic Client Registration. "
        "POST /oauth2/register to create a client."
    ),
    lifespan=lifespan,
)

app.include_router(
    oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=get_current_user,
        get_current_session=get_current_session,
    )
)


# ---------------------------------------------------------------------------
# Dev helpers
# ---------------------------------------------------------------------------
@app.get("/dev-login")
async def dev_login(user: str = "developer-user-1") -> JSONResponse:
    """Set a fake session cookie (development only)."""
    token = f"{user}-session"
    _fake_sessions[token] = user
    resp = JSONResponse({"session_token": token, "user_id": user})
    resp.set_cookie("session_token", token, httponly=True, samesite="lax")
    return resp


@app.get("/login")
async def login_stub(q: str = "") -> dict[str, str]:
    return {"message": "GET /dev-login to set a session cookie, then retry."}


@app.get("/consent")
async def consent_stub(q: str = "") -> dict[str, str]:
    return {"message": "POST /oauth2/consent with accepted=true&q=<blob>"}


# ---------------------------------------------------------------------------
# Annotated registration example (GET for documentation purposes)
# ---------------------------------------------------------------------------
@app.get("/example/registration-request")
async def registration_request_shape() -> dict[str, Any]:
    """
    Shows a complete RFC 7591 registration request body.
    POST this to /oauth2/register (with a valid session cookie if
    allow_unauthenticated_client_registration is False).
    """
    return {
        "_description": "POST this body to /oauth2/register",
        "client_name": "My Third-Party App",
        "redirect_uris": [
            "https://myapp.example.com/oauth/callback",
            "http://localhost:3000/oauth/callback",   # allowed for dev
        ],
        # grant_types: subset of what the auth server supports
        "grant_types": ["authorization_code", "refresh_token"],
        # response_types must match grant_types
        "response_types": ["code"],
        # scope: space-separated; must be subset of allowed_scopes
        "scope": "openid profile email offline_access api:read",
        # token_endpoint_auth_method: "client_secret_basic" (default) or "none" (public)
        "token_endpoint_auth_method": "client_secret_basic",
        # Optional metadata
        "client_uri": "https://myapp.example.com",
        "logo_uri": "https://myapp.example.com/logo.png",
        "tos_uri": "https://myapp.example.com/tos",
        "policy_uri": "https://myapp.example.com/privacy",
        "contacts": ["dev@myapp.example.com"],
    }


@app.get("/example/registration-response")
async def registration_response_shape() -> dict[str, Any]:
    """
    Shows the shape of a successful RFC 7591 registration response.
    The client_secret is returned ONCE and cannot be recovered later.
    """
    return {
        "_description": "Response from POST /oauth2/register",
        "client_id": "abc123xyz",
        "client_secret": "raw-secret-returned-only-once",
        "client_id_issued_at": 1700000000,
        "client_secret_expires_at": 1707776000,   # 0 = never expires
        "redirect_uris": ["https://myapp.example.com/oauth/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "openid profile email offline_access api:read",
        "token_endpoint_auth_method": "client_secret_basic",
    }


if __name__ == "__main__":
    uvicorn.run(
        "examples.dynamic_registration:app",
        host="0.0.0.0",
        port=8004,
        reload=True,
    )
