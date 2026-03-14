"""
main.py — Complete FastAPI OAuth 2.1 / OIDC authorization server.

This is the canonical starting point. It wires together:
  - SQLite in-memory database (swap for postgres_production.py in production)
  - oauth_provider() factory that mounts all OAuth 2.1 / OIDC endpoints
  - Minimal get_current_user / get_current_session stubs (replace with your auth layer)
  - A minimal login endpoint and consent endpoint to demonstrate the full flow

Run:
    uv run uvicorn examples.main:app --reload
    # or
    uv run python -m examples.main
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import Cookie, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from fastapi_oauth_provider import (
    OAuthOptions,
    SQLAlchemyAdapter,
    create_all_tables,
    make_sqlite_adapter,
    oauth_provider,
)

# ---------------------------------------------------------------------------
# 1. Storage
# ---------------------------------------------------------------------------
# make_sqlite_adapter returns (adapter, engine).  The adapter is passed to
# oauth_provider(); the engine is used to create tables at startup.
#
# For production swap this out for postgres_production.py.
adapter, engine = make_sqlite_adapter("sqlite+aiosqlite:///./oauth_example.db")


# ---------------------------------------------------------------------------
# 2. Fake session store  (replace with your real session / JWT middleware)
# ---------------------------------------------------------------------------
# Maps session_token → user_id.  A real app would use Redis, a signed cookie,
# or a JWT-based session; this dict is just for illustration.
_fake_sessions: dict[str, str] = {}


class FakeSession:
    """Minimal session object.  The library reads .id and .user_id from this."""

    def __init__(self, session_id: str, user_id: str) -> None:
        self.id = session_id
        self.user_id = user_id


# ---------------------------------------------------------------------------
# 3. get_current_user / get_current_session  (library-required dependencies)
# ---------------------------------------------------------------------------
# The library calls these on every protected endpoint.  They must:
#   - Return the current user / session object on success.
#   - Raise *any* exception when the user is not authenticated (the library
#     catches generic Exception and treats it as "unauthenticated").
#
# What you return from get_current_user is always converted to str() and used
# as the user_id stored in tokens, so return a stable unique identifier.


async def get_current_user(request: Request) -> str:
    session_token = request.cookies.get("session_token")
    if not session_token or session_token not in _fake_sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return _fake_sessions[session_token]


async def get_current_session(request: Request) -> FakeSession:
    session_token = request.cookies.get("session_token")
    if not session_token or session_token not in _fake_sessions:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = _fake_sessions[session_token]
    return FakeSession(session_id=session_token, user_id=user_id)


# ---------------------------------------------------------------------------
# 4. OAuthOptions
# ---------------------------------------------------------------------------
options = OAuthOptions(
    # Where to redirect unauthenticated users during /oauth2/authorize
    login_page="/login",
    # Where to redirect for the consent screen
    consent_page="/consent",
    # Scopes advertised in discovery documents
    scopes=["openid", "profile", "email", "offline_access"],
    # Token lifetimes (seconds)
    access_token_expires_in=3600,       # 1 hour
    refresh_token_expires_in=2592000,   # 30 days
    id_token_expires_in=36000,
    code_expires_in=600,                # 10 minutes
    # Pairwise subject identifiers — each client gets an opaque, client-specific sub.
    # Must be at least 32 characters.  Remove to use the raw user_id as sub.
    pairwise_secret=os.getenv("PAIRWISE_SECRET", "change-me-in-production-min32chars!!"),
    # RSA key pair — auto-generated and persisted to DB on first startup if not set.
    # Set these env vars in production to avoid key rotation on restart.
    private_key=os.getenv("OAUTH_PRIVATE_KEY"),
    public_key=os.getenv("OAUTH_PUBLIC_KEY"),
    # Issuer — derived from request.base_url if not set explicitly.
    # Set explicitly in production: issuer="https://auth.example.com"
    issuer=os.getenv("OAUTH_ISSUER"),
    # Allow RFC 7591 dynamic client registration (off by default).
    allow_dynamic_client_registration=False,
)


# ---------------------------------------------------------------------------
# 5. Lifespan — create tables before accepting requests
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(engine)
    yield
    await engine.dispose()


# ---------------------------------------------------------------------------
# 6. FastAPI app + mount OAuth router
# ---------------------------------------------------------------------------
app = FastAPI(
    title="My OAuth 2.1 Authorization Server",
    lifespan=lifespan,
)

oauth_router = oauth_provider(
    options=options,
    adapter=adapter,
    get_current_user=get_current_user,
    get_current_session=get_current_session,
)

app.include_router(oauth_router)


# ---------------------------------------------------------------------------
# 7. Minimal login endpoint  (replace with your real auth flow)
# ---------------------------------------------------------------------------
# The /oauth2/authorize endpoint redirects unauthenticated users to
# options.login_page ("/login") with the signed OAuth state as ?q=<blob>.
# After login, redirect back to /oauth2/continue?q=<same blob>.


@app.get("/login", response_class=HTMLResponse)
async def login_page(q: str = "") -> HTMLResponse:
    """Render a minimal login form that posts to /login/submit."""
    return HTMLResponse(f"""
    <html><body>
      <h2>Sign in</h2>
      <form method="POST" action="/login/submit">
        <input type="hidden" name="q" value="{q}" />
        <label>Username: <input name="username" value="alice" /></label><br/>
        <label>Password: <input type="password" name="password" value="secret" /></label><br/>
        <button type="submit">Sign in</button>
      </form>
    </body></html>
    """)


@app.post("/login/submit")
async def login_submit(
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    q: str = Form(""),
) -> RedirectResponse:
    """
    Validate credentials (stub — always accepts), set a session cookie,
    then redirect back to /oauth2/continue to resume the OAuth flow.
    """
    # TODO: replace with real credential check
    if password != "secret":
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Create a fake session
    import secrets

    session_token = secrets.token_urlsafe(32)
    _fake_sessions[session_token] = username  # username is the user_id here

    redirect_url = f"/oauth2/continue?q={q}" if q else "/"
    resp = RedirectResponse(url=redirect_url, status_code=303)
    resp.set_cookie("session_token", session_token, httponly=True, samesite="lax")
    return resp


# ---------------------------------------------------------------------------
# 8. Minimal consent endpoint  (replace with your real UI)
# ---------------------------------------------------------------------------
# After login, /oauth2/authorize may redirect to options.consent_page ("/consent")
# if the user has not yet consented for this client+scope combination.
# The page receives the signed state blob as ?q=<blob>.
# On accept: POST to /oauth2/consent with accepted=true and the q blob.
# On deny:   POST to /oauth2/consent with accepted=false.


@app.get("/consent", response_class=HTMLResponse)
async def consent_page(q: str = "") -> HTMLResponse:
    """Render a minimal consent form."""
    return HTMLResponse(f"""
    <html><body>
      <h2>Authorize application</h2>
      <p>This application is requesting access to your account.</p>
      <form method="POST" action="/oauth2/consent">
        <input type="hidden" name="q" value="{q}" />
        <button name="accepted" value="true"  type="submit">Allow</button>
        <button name="accepted" value="false" type="submit">Deny</button>
      </form>
    </body></html>
    """)


# ---------------------------------------------------------------------------
# 9. Home page — quick smoke test
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def home() -> HTMLResponse:
    return HTMLResponse("""
    <html><body>
      <h2>OAuth 2.1 Authorization Server</h2>
      <ul>
        <li><a href="/.well-known/openid-configuration">OIDC Discovery</a></li>
        <li><a href="/jwks">JWKS</a></li>
        <li><a href="/docs">API docs</a></li>
      </ul>
    </body></html>
    """)


# ---------------------------------------------------------------------------
# 10. Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    uvicorn.run("examples.main:app", host="0.0.0.0", port=8000, reload=True)
