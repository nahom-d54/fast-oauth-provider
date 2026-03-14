"""
trusted_clients.py — In-memory trusted clients and pairwise subject identifiers.

Two features are demonstrated together because they are commonly used for the
same use-case: first-party clients (your own web app, mobile app, CLI) that are
configured at deploy time rather than being stored in the database.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Feature 1: cached_trusted_clients
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  A dict[str, OAuthClientConfig] passed to OAuthOptions.  When the library
  looks up a client by client_id it checks this dict first — before hitting
  the database.  Useful for:

    • First-party single-page apps or mobile apps known at deploy time
    • Avoiding a DB round-trip on every authorization request for high-traffic
      clients
    • Clients that must never be deleted accidentally through the management API
      (deletion of trusted clients is blocked by the library)

  Trusted clients are stored in memory (TTLCache, 5-minute default).  They do
  NOT need to be in the database.  Their secrets (if any) still go through the
  normal argon2id / AES-GCM verification path.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Feature 2: pairwise_secret + pairwise subject identifiers
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  When pairwise_secret is set in OAuthOptions, the `sub` claim in tokens and
  the userinfo endpoint is NOT the raw user_id.  Instead it is:

      sub = HMAC-SHA256(pairwise_secret, "{sector_identifier}.{user_id}")

  where sector_identifier is the hostname of the client's first redirect_uri
  (or the client_id for clients with no redirect_uris).

  This means the same user gets a different opaque `sub` value for every
  distinct client domain.  Two unrelated clients cannot correlate users by sub.

  Requirements:
    - pairwise_secret must be at least 32 characters.
    - All JWTs are RS256-signed (pairwise sub is incompatible with disable_jwt_plugin).

Run:
    uv run uvicorn examples.trusted_clients:app --reload --port 8003
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Request

from fastapi_oauth_provider import (
    OAuthClientConfig,
    OAuthOptions,
    create_all_tables,
    make_sqlite_adapter,
    oauth_provider,
)

# ---------------------------------------------------------------------------
# 1. Define trusted (first-party) clients
# ---------------------------------------------------------------------------
# These clients are declared at deploy time.  They bypass the database for
# reads but are still subject to all the same OAuth rules (PKCE, scope checks,
# consent, etc.).
#
# Fields mirror OAuthClientConfig — see config.py for the full field list.

TRUSTED_CLIENTS: dict[str, OAuthClientConfig] = {
    # ── Web SPA — public client, PKCE required ──────────────────────────────
    "web-app": OAuthClientConfig(
        client_id="web-app",
        client_secret=None,          # public client — no secret
        redirect_uris=[
            "http://localhost:3000/auth/callback",
            "https://app.example.com/auth/callback",
        ],
        scopes=["openid", "profile", "email", "offline_access"],
        grant_types=["authorization_code", "refresh_token"],
        public=True,
        skip_consent=True,           # first-party: skip consent screen
        require_pkce=True,
    ),

    # ── Mobile app — public client, PKCE required ───────────────────────────
    "mobile-app": OAuthClientConfig(
        client_id="mobile-app",
        client_secret=None,
        redirect_uris=[
            "com.example.myapp://oauth/callback",   # custom URI scheme
        ],
        scopes=["openid", "profile", "email", "offline_access"],
        grant_types=["authorization_code", "refresh_token"],
        public=True,
        skip_consent=True,
        require_pkce=True,
    ),

    # ── Internal service — confidential client ──────────────────────────────
    # Secrets for trusted clients can be set here as the raw value; the
    # library will verify them through the normal hash/encrypt path.
    # Use a strong, randomly generated secret in production.
    "internal-dashboard": OAuthClientConfig(
        client_id="internal-dashboard",
        client_secret=os.getenv("DASHBOARD_CLIENT_SECRET", "dev-secret-change-me!!"),
        redirect_uris=["https://dashboard.internal.example.com/callback"],
        scopes=["openid", "profile", "email", "admin:read"],
        grant_types=["authorization_code", "refresh_token"],
        public=False,
        skip_consent=True,
        require_pkce=True,
    ),
}

# ---------------------------------------------------------------------------
# 2. Fake session helpers
# ---------------------------------------------------------------------------
_fake_sessions: dict[str, str] = {
    "alice-session": "alice",
    "bob-session": "bob",
}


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
# 3. OAuthOptions — wire in both features
# ---------------------------------------------------------------------------
options = OAuthOptions(
    login_page="/login",
    consent_page="/consent",
    scopes=["openid", "profile", "email", "offline_access", "admin:read"],

    # ── Trusted clients ──────────────────────────────────────────────────────
    # The library checks this dict on every client_id lookup before hitting
    # the database.  Entries are cached in a TTLCache (5-minute TTL by default).
    cached_trusted_clients=TRUSTED_CLIENTS,

    # ── Pairwise subjects ────────────────────────────────────────────────────
    # With this set, every client will see a different `sub` for the same user.
    # alice's sub for web-app  ≠  alice's sub for mobile-app
    # Must be >= 32 characters.
    pairwise_secret=os.getenv(
        "PAIRWISE_SECRET",
        "my-super-secret-pairwise-key-min32!",
    ),

    # RSA key pair for JWT signing
    private_key=os.getenv("OAUTH_PRIVATE_KEY"),
    public_key=os.getenv("OAUTH_PUBLIC_KEY"),
    issuer=os.getenv("OAUTH_ISSUER", "http://localhost:8003"),
)

# ---------------------------------------------------------------------------
# 4. App
# ---------------------------------------------------------------------------
adapter, engine = make_sqlite_adapter("sqlite+aiosqlite:///./trusted_clients_example.db")


@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(engine)
    yield
    await engine.dispose()


app = FastAPI(title="Trusted Clients + Pairwise Sub Example", lifespan=lifespan)
app.include_router(
    oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=get_current_user,
        get_current_session=get_current_session,
    )
)


# ---------------------------------------------------------------------------
# 5. Dev helpers
# ---------------------------------------------------------------------------
@app.get("/dev-login")
async def dev_login(user: str = "alice") -> dict[str, str]:
    """Set a fake session cookie (development only)."""
    token = f"{user}-session"
    _fake_sessions[token] = user
    from fastapi.responses import JSONResponse

    resp = JSONResponse({"session_token": token})
    resp.set_cookie("session_token", token, httponly=True, samesite="lax")
    return resp  # type: ignore[return-value]


@app.get("/login")
async def login_stub(q: str = "") -> dict[str, str]:
    return {"message": "GET /dev-login?user=alice to set session cookie, then retry."}


@app.get("/consent")
async def consent_stub(q: str = "") -> dict[str, str]:
    return {"message": "POST /oauth2/consent with accepted=true&q=<blob>"}


@app.get("/info")
async def info() -> dict[str, object]:
    """Show the configured trusted client_ids."""
    return {
        "trusted_client_ids": list(TRUSTED_CLIENTS.keys()),
        "pairwise_enabled": options.pairwise_secret is not None,
        "note": (
            "Pairwise: same user gets a DIFFERENT sub for each client. "
            "Try /oauth2/userinfo with tokens from web-app vs mobile-app."
        ),
    }


if __name__ == "__main__":
    uvicorn.run("examples.trusted_clients:app", host="0.0.0.0", port=8003, reload=True)
