"""
mcp_resource_server.py — Model Context Protocol (MCP) resource server.

The Model Context Protocol (MCP) defines how AI tool/resource servers advertise
their OAuth requirements so that clients can discover and obtain the right tokens
automatically.

This file demonstrates two separate apps running together:

  auth_server  — The authorization server (identical to main.py).
                 Runs on port 8000.  Issues tokens.

  resource_app — A protected resource server that:
                   * Serves /.well-known/oauth-protected-resource (RFC 8707)
                   * Validates Bearer tokens on protected routes
                   * Returns WWW-Authenticate headers on 401 responses

Architecture:
    MCP Client
        │
        ├─► GET /.well-known/oauth-protected-resource   (resource_app, port 8001)
        │       ↳ Returns: {"authorization_servers": ["http://localhost:8000"]}
        │
        ├─► GET /.well-known/openid-configuration       (auth_server, port 8000)
        │       ↳ Returns token_endpoint, authorization_endpoint, …
        │
        ├─► POST /oauth2/token  (auth_server, port 8000)
        │       ↳ Returns access_token
        │
        └─► GET /api/tools      (resource_app, port 8001)
                Authorization: Bearer <access_token>
                ↳ Returns tool list

Run both servers together:
    # Terminal 1
    uv run uvicorn examples.mcp_resource_server:auth_server --port 8000

    # Terminal 2
    uv run uvicorn examples.mcp_resource_server:resource_app --port 8001

Or run the combined demo script:
    uv run python -m examples.mcp_resource_server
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
from fastapi_oauth_provider.endpoints.mcp import (
    make_protected_resource_metadata_router,
    mcp_middleware,
    verify_access_token_for_resource,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
AUTH_SERVER_URL = os.getenv("AUTH_SERVER_URL", "http://localhost:8000")
RESOURCE_SERVER_URL = os.getenv("RESOURCE_SERVER_URL", "http://localhost:8001")

# Public key for the auth server — used by the resource server to verify JWTs
# locally without making a network call to /introspect on every request.
# In production: load from an environment variable or fetch from JWKS once at startup.
AUTH_SERVER_PUBLIC_KEY: str | None = os.getenv("OAUTH_PUBLIC_KEY")

# ---------------------------------------------------------------------------
# ── AUTH SERVER ─────────────────────────────────────────────────────────────
# ---------------------------------------------------------------------------
auth_adapter, auth_engine = make_sqlite_adapter("sqlite+aiosqlite:///./mcp_auth.db")

_fake_sessions: dict[str, str] = {}
_fake_sessions["alice-session"] = "alice"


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


auth_options = OAuthOptions(
    login_page="/login",
    consent_page="/consent",
    scopes=["openid", "profile", "tools:read", "tools:write"],
    issuer=AUTH_SERVER_URL,
    # valid_audiences tells the auth server which audiences are acceptable
    # when validating tokens for the resource server.
    valid_audiences=[RESOURCE_SERVER_URL],
    private_key=os.getenv("OAUTH_PRIVATE_KEY"),
    public_key=os.getenv("OAUTH_PUBLIC_KEY"),
)


@asynccontextmanager
async def auth_lifespan(app: FastAPI):  # type: ignore[type-arg]
    await create_all_tables(auth_engine)
    yield
    await auth_engine.dispose()


auth_server = FastAPI(title="MCP Auth Server", lifespan=auth_lifespan)
auth_server.include_router(
    oauth_provider(
        options=auth_options,
        adapter=auth_adapter,
        get_current_user=get_current_user,
        get_current_session=get_current_session,
    )
)


@auth_server.get("/login")
async def auth_login(q: str = "") -> dict[str, str]:
    return {"message": "Stub. Set cookie 'session_token=alice-session' and retry."}


@auth_server.get("/consent")
async def auth_consent(q: str = "") -> dict[str, str]:
    return {"message": "POST to /oauth2/consent with accepted=true&q=<blob>"}


# ---------------------------------------------------------------------------
# ── RESOURCE SERVER ──────────────────────────────────────────────────────────
# ---------------------------------------------------------------------------
resource_app = FastAPI(title="MCP Resource Server")

# 1. Serve /.well-known/oauth-protected-resource (RFC 8707)
#    MCP clients fetch this to discover which authorization server to use.
resource_app.include_router(
    make_protected_resource_metadata_router(
        resource_url=RESOURCE_SERVER_URL,
        auth_server_url=AUTH_SERVER_URL,
    )
)


# ---------------------------------------------------------------------------
# 2. Token verification helper
# ---------------------------------------------------------------------------
async def require_token(
    request: Request,
    required_scopes: list[str] | None = None,
) -> dict[str, Any]:
    """
    Extract and validate the Bearer token from the Authorization header.

    Raises HTTPException(401) if missing or invalid.
    Raises HTTPException(403) if required scopes are absent.

    Returns the JWT claims dict on success.
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing Bearer token",
            headers={
                "WWW-Authenticate": (
                    f'Bearer resource_metadata="{RESOURCE_SERVER_URL}'
                    f'/.well-known/oauth-protected-resource"'
                )
            },
        )
    token = auth_header.removeprefix("Bearer ")

    return await verify_access_token_for_resource(
        token=token,
        jwks_url=f"{AUTH_SERVER_URL}/jwks",      # not used for local verification
        audience=RESOURCE_SERVER_URL,
        issuer=AUTH_SERVER_URL,
        scopes=required_scopes,
        public_key=AUTH_SERVER_PUBLIC_KEY,        # local RS256 verification
    )


# ---------------------------------------------------------------------------
# 3. Protected resource endpoints
# ---------------------------------------------------------------------------
@resource_app.get("/api/tools")
@mcp_middleware  # type: ignore[arg-type]
async def list_tools(request: Request) -> JSONResponse:
    """
    List available MCP tools.  Requires 'tools:read' scope.

    The @mcp_middleware decorator attaches the correct WWW-Authenticate header
    to any 401 response, so MCP clients can discover the auth server.
    """
    claims = await require_token(request, required_scopes=["tools:read"])
    return JSONResponse(
        {
            "tools": [
                {"name": "search", "description": "Search the knowledge base"},
                {"name": "summarize", "description": "Summarize a document"},
            ],
            "authenticated_as": claims.get("sub"),
        }
    )


@resource_app.get("/api/tools/{tool_name}/invoke")
@mcp_middleware  # type: ignore[arg-type]
async def invoke_tool(tool_name: str, request: Request) -> JSONResponse:
    """Invoke a tool.  Requires 'tools:write' scope."""
    claims = await require_token(request, required_scopes=["tools:write"])
    return JSONResponse(
        {
            "tool": tool_name,
            "result": f"Invoked by {claims.get('sub')}",
        }
    )


@resource_app.get("/api/public")
async def public_endpoint() -> JSONResponse:
    """No auth required — useful for health checks."""
    return JSONResponse({"status": "ok", "auth_server": AUTH_SERVER_URL})


# ---------------------------------------------------------------------------
# Combined entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import threading

    def run_auth() -> None:
        uvicorn.run(auth_server, host="0.0.0.0", port=8000, log_level="warning")

    def run_resource() -> None:
        uvicorn.run(resource_app, host="0.0.0.0", port=8001, log_level="warning")

    print(f"Auth server   : {AUTH_SERVER_URL}")
    print(f"Resource server: {RESOURCE_SERVER_URL}")
    print()
    print("Protected resource metadata:")
    print(f"  {RESOURCE_SERVER_URL}/.well-known/oauth-protected-resource")
    print()
    print("OIDC discovery:")
    print(f"  {AUTH_SERVER_URL}/.well-known/openid-configuration")

    t1 = threading.Thread(target=run_auth, daemon=True)
    t2 = threading.Thread(target=run_resource, daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
