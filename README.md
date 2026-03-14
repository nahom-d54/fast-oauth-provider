# fastapi-oauth-provider

A production-ready OAuth 2.1 / OIDC authorization server library for FastAPI. Drop it into any existing FastAPI app to get a fully spec-compliant authorization server with a single function call.

## Features

- **OAuth 2.1 compliant** — authorization code (with PKCE), client credentials, refresh token grants
- **OIDC** — discovery document, JWKS, ID tokens, userinfo endpoint, RP-initiated logout
- **JWT and opaque access tokens** — RS256/EdDSA asymmetric JWTs (auto-generated key pair) or opaque tokens
- **Argon2id client secret hashing** — secure by default, with optional AES-GCM encryption mode
- **Refresh token rotation with replay-attack detection** — second use of a revoked refresh token wipes all tokens for that user+client
- **PKCE enforced** — S256 only; required for public clients
- **Dynamic client registration** — RFC 7591, with configurable scope allowlist
- **Pairwise subject identifiers** — HMAC-SHA256 based, per-client opaque `sub` values
- **MCP (Model Context Protocol) support** — `WWW-Authenticate` headers, protected resource metadata (RFC 8707)
- **Rate limiting** — per-endpoint limits via slowapi, fully configurable
- **Consent management** — built-in consent records, skip-consent flag per client
- **SQLAlchemy 2.x async** — ships with a `SQLAlchemyAdapter`; bring your own session factory
- **Custom claims hooks** — async callables for userinfo, ID token, and access token claims
- **Python 3.11+**

---

## Installation

```bash
pip install fastapi-oauth-provider
```

With SQLite support (for development/testing):

```bash
pip install "fastapi-oauth-provider[sqlite]"
```

With PostgreSQL support:

```bash
pip install "fastapi-oauth-provider[postgres]"
```

---

## Quickstart

```python
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, Request
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession

from fastapi_oauth_provider import oauth_provider, OAuthOptions
from fastapi_oauth_provider.database import SQLAlchemyAdapter, make_sqlite_adapter
from fastapi_oauth_provider.schema import Base

# --- Your existing auth dependencies ---
async def get_current_user(request: Request):
    # Return the authenticated user object, or None if unauthenticated.
    # The library calls this on protected endpoints (userinfo, consent, etc.)
    ...

async def get_current_session(request: Request):
    # Return the current session object, or None.
    ...

# --- Database setup ---
engine = create_async_engine("sqlite+aiosqlite:///./oauth.db")
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)

@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield

app = FastAPI(lifespan=lifespan)

# --- Mount the OAuth provider ---
adapter = SQLAlchemyAdapter(SessionLocal)

router = oauth_provider(
    options=OAuthOptions(
        login_page="/login",
        consent_page="/consent",
        scopes=["openid", "profile", "email", "offline_access"],
        allow_dynamic_client_registration=True,
    ),
    adapter=adapter,
    get_current_user=get_current_user,
    get_current_session=get_current_session,
)

app.include_router(router)
```

That's it. Your app now exposes a full OAuth 2.1 / OIDC authorization server.

---

## Endpoints

### OAuth 2.1 / OIDC

| Method | Path                  | Description                                                                       |
| ------ | --------------------- | --------------------------------------------------------------------------------- |
| `GET`  | `/oauth2/authorize`   | Authorization endpoint — PKCE validation, prompt handling, login/consent redirect |
| `POST` | `/oauth2/token`       | Token endpoint — `authorization_code`, `client_credentials`, `refresh_token`      |
| `POST` | `/oauth2/introspect`  | RFC 7662 token introspection — JWT + opaque + refresh tokens                      |
| `POST` | `/oauth2/revoke`      | RFC 7009 token revocation — JWT + opaque + refresh tokens                         |
| `GET`  | `/oauth2/userinfo`    | OIDC userinfo — pairwise sub resolution, custom claims hook                       |
| `POST` | `/oauth2/consent`     | Accept or deny an authorization request                                           |
| `POST` | `/oauth2/continue`    | Continue auth flow after login, signup, or account selection                      |
| `GET`  | `/oauth2/end-session` | OIDC RP-Initiated Logout                                                          |
| `POST` | `/oauth2/register`    | RFC 7591 Dynamic Client Registration                                              |

### Discovery & Keys

| Method | Path                                      | Description                            |
| ------ | ----------------------------------------- | -------------------------------------- |
| `GET`  | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server Metadata |
| `GET`  | `/.well-known/openid-configuration`       | OIDC Discovery Document                |
| `GET`  | `/{jwks_path}`                            | JSON Web Key Set (default: `/jwks`)    |

### Client Management

| Method  | Path                           | Auth    | Description                                        |
| ------- | ------------------------------ | ------- | -------------------------------------------------- |
| `POST`  | `/admin/oauth2/create-client`  | Admin   | Full field set including server-only fields        |
| `POST`  | `/oauth2/create-client`        | Session | User-facing client creation                        |
| `GET`   | `/oauth2/get-client`           | Session | Get client by ID (owner/reference check)           |
| `GET`   | `/oauth2/public-client`        | None    | Public fields only (name, uri, icon, tos, policy)  |
| `GET`   | `/oauth2/get-clients`          | Session | List all clients for user or org reference         |
| `PATCH` | `/admin/oauth2/update-client`  | Admin   | Update any field                                   |
| `POST`  | `/oauth2/update-client`        | Session | Owner/reference check                              |
| `POST`  | `/oauth2/client/rotate-secret` | Session | Rotate client secret; returned once, then hashed   |
| `POST`  | `/oauth2/delete-client`        | Session | Owner/reference check; blocked for trusted clients |

### Consent Management

| Method | Path                     | Auth    |
| ------ | ------------------------ | ------- |
| `GET`  | `/oauth2/get-consent`    | Session |
| `GET`  | `/oauth2/get-consents`   | Session |
| `POST` | `/oauth2/update-consent` | Session |
| `POST` | `/oauth2/delete-consent` | Session |

---

## Configuration

`OAuthOptions` accepts the following fields:

```python
OAuthOptions(
    # Required
    login_page="/login",        # Redirect URL for unauthenticated users
    consent_page="/consent",    # Redirect URL for the consent screen

    # Allowed scopes
    scopes=["openid", "profile", "email", "offline_access"],

    # Token lifetimes (seconds)
    access_token_expires_in=3600,
    refresh_token_expires_in=2592000,  # 30 days
    id_token_expires_in=36000,
    code_expires_in=600,
    m2m_access_token_expires_in=3600,
    scope_expirations={},              # Per-scope TTL overrides: {"api:read": 1800}

    # Dynamic client registration
    allow_dynamic_client_registration=False,
    allow_unauthenticated_client_registration=False,
    client_registration_default_scopes=None,
    client_registration_allowed_scopes=None,
    client_registration_client_secret_expiration=None,

    # Pairwise subject identifiers
    pairwise_secret=None,   # Min 32 chars; enables per-client opaque sub values

    # Custom claims (async callables)
    custom_userinfo_claims=None,      # async def f(user, client, scopes) -> dict
    custom_id_token_claims=None,      # async def f(user, client, scopes) -> dict
    custom_access_token_claims=None,  # async def f(user, client, scopes) -> dict

    # RBAC for client management endpoints
    client_privileges=None,   # async def f(request, client) -> bool

    # JWT key pair (auto-generated if not provided)
    private_key=None,   # PEM string
    public_key=None,    # PEM string
    jwks_path="/jwks",

    # Disable JWT plugin (use HS256 + client secret for ID tokens; opaque access tokens)
    disable_jwt_plugin=False,

    # Issuer (derived from base URL if not provided)
    issuer=None,

    # Rate limit overrides
    rate_limit=None,   # RateLimitConfig(token=20, authorize=30, ...)

    # Client secret storage: "hashed" (argon2id) or "encrypted" (AES-GCM)
    store_client_secret="hashed",
)
```

---

## Storage

### Production (PostgreSQL)

```python
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from fastapi_oauth_provider.database import SQLAlchemyAdapter

engine = create_async_engine("postgresql+asyncpg://user:pass@localhost/mydb")
SessionLocal = async_sessionmaker(engine)
adapter = SQLAlchemyAdapter(SessionLocal)
```

### Development / Testing (SQLite in-memory)

```python
from fastapi_oauth_provider.database import make_sqlite_adapter

adapter, engine = await make_sqlite_adapter("sqlite+aiosqlite:///:memory:")
```

### Custom Adapter

Subclass `StorageAdapter` and implement all abstract methods to use any backend:

```python
from fastapi_oauth_provider.database import StorageAdapter

class RedisAdapter(StorageAdapter):
    async def find_client(self, client_id: str): ...
    async def store_verification(self, key: str, value: dict, expires_in: int): ...
    # ... implement all abstract methods
```

---

## Token Types

| Mode            | Access Token                 | ID Token                        | Set by                     |
| --------------- | ---------------------------- | ------------------------------- | -------------------------- |
| JWT (default)   | RS256/EdDSA signed JWT       | RS256/EdDSA signed JWT          | `disable_jwt_plugin=False` |
| Opaque fallback | Random token, SHA-256 stored | HS256 signed with client secret | `disable_jwt_plugin=True`  |

JWT access tokens are stateless. Revocation is tracked via a short-lived marker in the verification store, checked on every introspect/resource-server call.

---

## MCP Integration

For resource servers following the [Model Context Protocol](https://modelcontextprotocol.io):

```python
from fastapi_oauth_provider.endpoints.mcp import (
    make_protected_resource_metadata_router,
    verify_access_token_for_resource,
    mcp_middleware,
)

# Add /.well-known/oauth-protected-resource metadata
app.include_router(
    make_protected_resource_metadata_router(
        resource_url="https://api.example.com",
        auth_server_url="https://auth.example.com",
    )
)

# Verify tokens on resource server endpoints
async def protected_endpoint(request: Request):
    claims = await verify_access_token_for_resource(
        token=request.headers.get("Authorization", "").removeprefix("Bearer "),
        jwks_url="https://auth.example.com/jwks",
        audience="https://api.example.com",
        issuer="https://auth.example.com",
        scopes=["api:read"],
    )
    return {"user": claims["sub"]}
```

---

## Custom Claims

```python
async def add_roles_to_access_token(user, client, scopes: list[str]) -> dict:
    return {"roles": user.roles, "org_id": user.org_id}

router = oauth_provider(
    options=OAuthOptions(
        login_page="/login",
        consent_page="/consent",
        custom_access_token_claims=add_roles_to_access_token,
    ),
    adapter=adapter,
    get_current_user=get_current_user,
    get_current_session=get_current_session,
)
```

---

## Rate Limits (defaults)

| Endpoint                  | Default   |
| ------------------------- | --------- |
| `POST /oauth2/token`      | 20 / 60s  |
| `GET /oauth2/authorize`   | 30 / 60s  |
| `POST /oauth2/introspect` | 100 / 60s |
| `POST /oauth2/revoke`     | 30 / 60s  |
| `POST /oauth2/register`   | 5 / 60s   |
| `GET /oauth2/userinfo`    | 60 / 60s  |

Override via `OAuthOptions(rate_limit=RateLimitConfig(token=50, ...))`.

---

## Testing

```bash
# Install dev dependencies
uv sync

# Run all tests
uv run pytest tests/ -q

# With coverage
uv run pytest tests/ --cov=fastapi_oauth_provider
```

Tests use an in-memory SQLite database and auto-generated RSA key pairs — no external services required.

---

## CI

A GitHub Actions workflow runs the full test suite on Python 3.11 and 3.12 on every push and pull request. See [`.github/workflows/test.yml`](.github/workflows/test.yml).

---

## Dependencies

| Package                     | Purpose                                  |
| --------------------------- | ---------------------------------------- |
| `fastapi`                   | Web framework                            |
| `sqlalchemy[asyncio]`       | Async ORM                                |
| `pydantic`                  | Request/response validation              |
| `python-jose[cryptography]` | RS256/EdDSA JWT signing and verification |
| `jwcrypto`                  | JWKS key generation and export           |
| `cryptography`              | AES-GCM client secret encryption         |
| `argon2-cffi`               | Argon2id client secret hashing           |
| `slowapi`                   | Rate limiting                            |
| `cachetools`                | In-memory TTL cache for trusted clients  |
| `uvicorn`                   | ASGI server (for running examples)       |
| `python-multipart`          | Form body parsing (token endpoint)       |

Optional: `asyncpg` (PostgreSQL), `aiosqlite` (SQLite).

---

## License

MIT
