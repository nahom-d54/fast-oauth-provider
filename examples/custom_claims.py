"""
custom_claims.py — Custom claim hooks for userinfo, ID tokens, and access tokens.

This example shows all three claim-extension hooks available in OAuthOptions:

    custom_userinfo_claims   — extra fields returned by GET /oauth2/userinfo
    custom_id_token_claims   — extra fields embedded in the signed ID token JWT
    custom_access_token_claims — extra fields embedded in the signed access token JWT

All three hooks are async callables.  Their signatures differ slightly; see below.

Run:
    uv run uvicorn examples.custom_claims:app --reload --port 8001
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request

from fastapi_oauth_provider import (
    OAuthOptions,
    create_all_tables,
    make_sqlite_adapter,
    oauth_provider,
)

# ---------------------------------------------------------------------------
# Fake user database  (replace with your real DB / ORM)
# ---------------------------------------------------------------------------
_USERS: dict[str, dict[str, Any]] = {
    "alice": {
        "sub": "alice",
        "name": "Alice Example",
        "email": "alice@example.com",
        "email_verified": True,
        "roles": ["admin", "user"],
        "org_id": "org-001",
        "plan": "pro",
    },
    "bob": {
        "sub": "bob",
        "name": "Bob Example",
        "email": "bob@example.com",
        "email_verified": False,
        "roles": ["user"],
        "org_id": "org-002",
        "plan": "free",
    },
}


# ---------------------------------------------------------------------------
# 1. custom_userinfo_claims
# ---------------------------------------------------------------------------
# Called by GET /oauth2/userinfo after the base claims (sub, name, email, …)
# are assembled.  Return a dict of *additional* claims to merge in.
#
# Signature:
#   async def hook(user_id: str, scopes: list[str], client_id: str) -> dict[str, Any]
#
# Arguments:
#   user_id   — the authenticated user's ID (string, as stored in the token)
#   scopes    — list of scopes granted for this token (e.g. ["openid", "profile"])
#   client_id — the OAuth client that requested the token


async def custom_userinfo_claims(
    user_id: str,
    scopes: list[str],
    client_id: str,
) -> dict[str, Any]:
    user = _USERS.get(user_id, {})
    extra: dict[str, Any] = {}

    # Only add role info if the "profile" scope was granted
    if "profile" in scopes:
        extra["roles"] = user.get("roles", [])
        extra["org_id"] = user.get("org_id")

    # Only add plan info if a custom "billing" scope was granted
    if "billing" in scopes:
        extra["plan"] = user.get("plan")

    return extra


# ---------------------------------------------------------------------------
# 2. custom_id_token_claims
# ---------------------------------------------------------------------------
# Called when an ID token is being minted (authorization_code grant with
# the "openid" scope, or refresh_token grant).  Return extra claims to embed
# directly in the signed JWT.
#
# Signature:
#   async def hook(claims: dict[str, Any]) -> dict[str, Any]
#
# Arguments:
#   claims — the base claims dict already assembled by the library.  Includes
#             sub, iss, aud, iat, exp, nonce (if present), auth_time, etc.
#             You may read from it but should NOT mutate it.
#
# The returned dict is *merged* into the final token claims.


async def custom_id_token_claims(claims: dict[str, Any]) -> dict[str, Any]:
    user_id = claims.get("sub", "")
    user = _USERS.get(user_id, {})

    # Embed the user's org into the ID token so clients don't need to call
    # /userinfo just to determine which organisation the user belongs to.
    return {
        "org_id": user.get("org_id"),
        "email_verified": user.get("email_verified", False),
    }


# ---------------------------------------------------------------------------
# 3. custom_access_token_claims
# ---------------------------------------------------------------------------
# Called when a JWT access token is minted.  Return extra claims to embed in
# the access token.  Useful for adding RBAC roles so resource servers can
# make authorization decisions without calling /introspect.
#
# Signature:
#   async def hook(claims: dict[str, Any]) -> dict[str, Any]
#
# Arguments:
#   claims — the base access token claims (sub, iss, aud, scope, azp, …).


async def custom_access_token_claims(claims: dict[str, Any]) -> dict[str, Any]:
    user_id = claims.get("sub", "")
    user = _USERS.get(user_id, {})

    return {
        "roles": user.get("roles", []),
        "org_id": user.get("org_id"),
    }


# ---------------------------------------------------------------------------
# Fake session helpers  (same pattern as main.py)
# ---------------------------------------------------------------------------
_fake_sessions: dict[str, str] = {}
# Pre-seed a session so you can test without logging in manually:
_fake_sessions["alice-token"] = "alice"
_fake_sessions["bob-token"] = "bob"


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
# Storage, options, app
# ---------------------------------------------------------------------------
adapter, engine = make_sqlite_adapter("sqlite+aiosqlite:///./custom_claims_example.db")


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(engine)
    yield
    await engine.dispose()


options = OAuthOptions(
    login_page="/login",
    consent_page="/consent",
    scopes=["openid", "profile", "email", "offline_access", "billing"],
    pairwise_secret=os.getenv("PAIRWISE_SECRET", "change-me-in-production-min32chars!!"),
    # Plug in all three hooks:
    custom_userinfo_claims=custom_userinfo_claims,
    custom_id_token_claims=custom_id_token_claims,
    custom_access_token_claims=custom_access_token_claims,
)

app = FastAPI(title="Custom Claims Example", lifespan=lifespan)

app.include_router(
    oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=get_current_user,
        get_current_session=get_current_session,
    )
)


# ---------------------------------------------------------------------------
# Minimal login — pre-sets cookie so you can test interactively.
# e.g. GET /dev-login?user=alice  then visit /oauth2/authorize
# ---------------------------------------------------------------------------
@app.get("/dev-login")
async def dev_login(user: str = "alice") -> dict[str, str]:
    """Set a fake session cookie for the given user (development only)."""
    if user not in _USERS:
        raise HTTPException(status_code=404, detail=f"Unknown user: {user}")
    # Re-use the predictable token for simplicity
    token = f"{user}-token"
    _fake_sessions[token] = user
    from fastapi.responses import JSONResponse

    resp = JSONResponse({"session_token": token, "user_id": user})
    resp.set_cookie("session_token", token, httponly=True, samesite="lax")
    return resp  # type: ignore[return-value]


@app.get("/login")
async def login_redirect(q: str = "") -> dict[str, str]:
    """Stub login page — in a real app this would render a form."""
    return {"message": "Use GET /dev-login?user=alice to set a session, then retry."}


@app.get("/consent")
async def consent_redirect(q: str = "") -> dict[str, str]:
    """Stub consent page."""
    return {"message": "POST to /oauth2/consent with accepted=true&q=<blob> to approve."}


if __name__ == "__main__":
    uvicorn.run("examples.custom_claims:app", host="0.0.0.0", port=8001, reload=True)
