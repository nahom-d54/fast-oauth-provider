"""
postgres_production.py — Production-ready setup with PostgreSQL.

This file is the template for deploying fastapi-oauth-provider in production.
It covers:

  1. PostgreSQL connection via asyncpg with connection pool tuning
  2. SQLAlchemyAdapter wiring
  3. Table creation via create_all_tables (or Alembic — see note below)
  4. Loading RSA keys and secrets from environment variables
  5. OAuthOptions configured for production security
  6. get_current_user / get_current_session with a real JWT-based session
  7. Rate limit customisation
  8. Token prefix configuration

Prerequisites:
    pip install "fastapi-oauth-provider[postgres]"
    # or
    uv add "fastapi-oauth-provider[postgres]"

Environment variables (required in production):
    DATABASE_URL          postgresql+asyncpg://user:pass@host:5432/dbname
    OAUTH_PRIVATE_KEY     PEM-encoded RSA-2048 private key (newlines as \\n)
    OAUTH_PUBLIC_KEY      PEM-encoded RSA-2048 public key
    OAUTH_ISSUER          https://auth.example.com
    PAIRWISE_SECRET       Random string >= 32 chars
    ENCRYPTION_KEY        32-byte hex string for AES-GCM client secret encryption
    SESSION_SECRET        Secret used to verify your session JWTs / cookies

Run:
    uv run uvicorn examples.postgres_production:app --host 0.0.0.0 --port 8000 --workers 4

Alembic note:
    create_all_tables() is suitable for greenfield deployments.  For an existing
    database or for incremental migrations use Alembic:

        alembic init alembic
        # In alembic/env.py set:
        #   from fastapi_oauth_provider.schema import Base
        #   target_metadata = Base.metadata
        alembic revision --autogenerate -m "add oauth tables"
        alembic upgrade head
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_oauth_provider import (
    OAuthOptions,
    RateLimitConfig,
    SQLAlchemyAdapter,
    TokenPrefixConfig,
    create_all_tables,
    oauth_provider,
)

# ---------------------------------------------------------------------------
# 1. Load configuration from environment
# ---------------------------------------------------------------------------
DATABASE_URL: str = os.environ.get(
    "DATABASE_URL",
    # Fallback for local dev — use postgres_production.py only with a real DB
    "postgresql+asyncpg://postgres:postgres@localhost:5432/oauth_example",
)

# RSA key pair.  Generate once with:
#   openssl genrsa -out private.pem 2048
#   openssl rsa -in private.pem -pubout -out public.pem
# Then export as environment variables (replace newlines with \n).
PRIVATE_KEY: str | None = os.environ.get("OAUTH_PRIVATE_KEY")
PUBLIC_KEY: str | None = os.environ.get("OAUTH_PUBLIC_KEY")

# Issuer — must match the public URL of this authorization server exactly.
ISSUER: str = os.environ.get("OAUTH_ISSUER", "https://auth.example.com")

# Pairwise subject secret — must be >= 32 chars and stable across restarts.
PAIRWISE_SECRET: str = os.environ.get(
    "PAIRWISE_SECRET",
    "replace-this-in-production-min-32-chars!!",
)

# AES-GCM encryption key for client secrets (32 hex chars = 16 bytes = AES-128).
# Use os.urandom(32) to generate, then store as hex.
_enc_hex = os.environ.get("ENCRYPTION_KEY", "")
ENCRYPTION_KEY: bytes | None = bytes.fromhex(_enc_hex) if len(_enc_hex) == 64 else None

# ---------------------------------------------------------------------------
# 2. SQLAlchemy async engine with production pool settings
# ---------------------------------------------------------------------------
engine = create_async_engine(
    DATABASE_URL,
    # Pool size tuning — adjust based on your Postgres max_connections setting.
    # A rule of thumb: pool_size = workers * 2, max_overflow = pool_size
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,      # test connections before use (handles stale connections)
    pool_recycle=3600,       # recycle connections every hour
    echo=False,              # set True to log all SQL (development only)
)

SessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)

adapter = SQLAlchemyAdapter(SessionLocal)

# ---------------------------------------------------------------------------
# 3. Session validation (replace with your actual auth middleware)
# ---------------------------------------------------------------------------
# This example reads a simple bearer token from the Authorization header and
# maps it to a user_id.  In a real application you would:
#   - Verify a signed JWT issued by your identity layer
#   - Or validate a session cookie via a session store (Redis, DB, etc.)
#   - Return a stable unique identifier for the authenticated user

_SESSION_STORE: dict[str, str] = {}   # token → user_id (in-memory, dev only)


class Session:
    """Minimal session object.  Library reads .id and .user_id."""

    def __init__(self, session_id: str, user_id: str) -> None:
        self.id = session_id
        self.user_id = user_id


async def get_current_user(request: Request) -> str:
    """
    Extract and validate the user from the incoming request.

    Returns the user_id (str) or raises HTTPException(401).
    The library converts the return value to str() — return any
    stable unique identifier (DB primary key, UUID, username, etc.).
    """
    # Example: Bearer token in Authorization header
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.removeprefix("Bearer ")
        # TODO: replace with real JWT validation
        # e.g.: claims = jwt.decode(token, SESSION_SECRET, algorithms=["HS256"])
        #        return claims["sub"]
        if token in _SESSION_STORE:
            return _SESSION_STORE[token]

    # Example: session cookie
    cookie = request.cookies.get("session_token")
    if cookie and cookie in _SESSION_STORE:
        return _SESSION_STORE[cookie]

    raise HTTPException(status_code=401, detail="Not authenticated")


async def get_current_session(request: Request) -> Session:
    """Return the current session object or raise HTTPException(401)."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth.removeprefix("Bearer ")
        if token in _SESSION_STORE:
            return Session(session_id=token, user_id=_SESSION_STORE[token])

    cookie = request.cookies.get("session_token")
    if cookie and cookie in _SESSION_STORE:
        return Session(session_id=cookie, user_id=_SESSION_STORE[cookie])

    raise HTTPException(status_code=401, detail="Not authenticated")


# ---------------------------------------------------------------------------
# 4. RBAC hook for admin endpoints
# ---------------------------------------------------------------------------
# POST /admin/oauth2/create-client and PATCH /admin/oauth2/update-client are
# gated by this callable.  Return True to allow, False / raise to deny.
#
# The `user` argument is whatever get_current_user returns — here a user_id str.

async def client_privileges(request: Request, user: Any) -> bool:
    """Allow admin endpoints only for users in the admin set."""
    ADMIN_USER_IDS = set(os.environ.get("ADMIN_USER_IDS", "").split(","))
    return str(user) in ADMIN_USER_IDS


# ---------------------------------------------------------------------------
# 5. OAuthOptions — production configuration
# ---------------------------------------------------------------------------
options = OAuthOptions(
    # Required pages (must be routes in your own app or a separate frontend)
    login_page="/login",
    consent_page="/consent",

    # Advertised scopes
    scopes=["openid", "profile", "email", "offline_access"],

    # Token lifetimes
    access_token_expires_in=3600,           # 1 hour
    refresh_token_expires_in=2592000,       # 30 days
    id_token_expires_in=36000,              # 10 hours
    code_expires_in=600,                    # 10 minutes
    m2m_access_token_expires_in=3600,

    # JWT key pair — loaded from env; auto-generated and persisted to DB if absent
    private_key=PRIVATE_KEY,
    public_key=PUBLIC_KEY,
    issuer=ISSUER,

    # Pairwise subject identifiers — per-client opaque sub values
    pairwise_secret=PAIRWISE_SECRET,

    # Client secret storage.
    # "encrypted" stores secrets with AES-GCM, allowing them to be decrypted
    # (needed if you ever want to display the secret to the owner again).
    # "hashed" (default, argon2id) is more secure but irreversible.
    store_client_secret="encrypted" if ENCRYPTION_KEY else "hashed",
    encryption_key=ENCRYPTION_KEY,

    # RBAC for admin endpoints
    client_privileges=client_privileges,

    # Rate limit overrides (defaults are usually fine for most deployments)
    rate_limit=RateLimitConfig(
        token="40/minute",        # doubled from default for high-traffic deployments
        authorize="60/minute",
        introspect="200/minute",
        revoke="60/minute",
        register_client="10/minute",
        userinfo="120/minute",
    ),

    # Token prefixes — useful for distinguishing token types in logs / support
    prefix=TokenPrefixConfig(
        access_token="at_",
        refresh_token="rt_",
        client_secret="cs_",
    ),

    # Dynamic client registration — disabled by default in production.
    # Enable only if you are building a developer platform.
    allow_dynamic_client_registration=False,

    # Suppress non-critical startup warnings (e.g. missing optional config)
    silence_warnings=False,
)

# ---------------------------------------------------------------------------
# 6. Lifespan — table creation
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):  # type: ignore[type-arg]
    # For Alembic-managed databases, remove this call and run `alembic upgrade head`
    # before starting the server.  create_all_tables() is safe to call repeatedly
    # (CREATE TABLE IF NOT EXISTS semantics).
    await create_all_tables(engine)
    yield
    await engine.dispose()


# ---------------------------------------------------------------------------
# 7. App
# ---------------------------------------------------------------------------
app = FastAPI(
    title="OAuth 2.1 Authorization Server",
    docs_url="/docs",
    redoc_url="/redoc",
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
# 8. Placeholder routes (replace with your real frontend)
# ---------------------------------------------------------------------------
@app.get("/login")
async def login_page(q: str = "") -> dict[str, str]:
    """Replace with your real login UI."""
    return {"redirect_to": f"/your-login-page?q={q}"}


@app.get("/consent")
async def consent_page(q: str = "") -> dict[str, str]:
    """Replace with your real consent UI."""
    return {"redirect_to": f"/your-consent-page?q={q}"}


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness probe for container orchestration."""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# 9. Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # For production use a process manager (gunicorn + uvicorn workers, or
    # supervisord) rather than running this directly.
    uvicorn.run(
        "examples.postgres_production:app",
        host="0.0.0.0",
        port=8000,
        # Do NOT use reload=True in production
        reload=False,
        # Match --workers to your CPU count
        workers=1,
        log_level="info",
    )
