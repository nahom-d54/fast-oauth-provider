# Examples

Runnable examples demonstrating different features of `fastapi-oauth-provider`.
Each file is a self-contained FastAPI application.

## Quick start

Install dependencies (SQLite support included for all examples):

```bash
uv sync --all-extras
```

Run any example:

```bash
uv run uvicorn examples.main:app --reload
```

---

## Files

### `main.py` — Complete app (start here)

The canonical starting point. A full OAuth 2.1 / OIDC authorization server with:

- SQLite database (swap for `postgres_production.py` in production)
- `oauth_provider()` factory mounting all endpoints
- Minimal login form and consent form stubs
- Annotated `OAuthOptions` with all commonly used fields

```bash
uv run uvicorn examples.main:app --reload --port 8000
```

Visit `http://localhost:8000/.well-known/openid-configuration` to confirm it is running.

---

### `custom_claims.py` — Custom claim hooks

Shows all three claim-extension hooks:

| Hook | Endpoint affected |
|---|---|
| `custom_userinfo_claims` | `GET /oauth2/userinfo` |
| `custom_id_token_claims` | ID token JWT (authorization_code flow) |
| `custom_access_token_claims` | Access token JWT |

Each hook is an `async def` that returns a `dict` of extra claims to merge in.
Includes a `/dev-login` endpoint for quick interactive testing.

```bash
uv run uvicorn examples.custom_claims:app --reload --port 8001
# Set session: GET http://localhost:8001/dev-login?user=alice
```

---

### `client_credentials.py` — Machine-to-machine (M2M) flow

End-to-end walkthrough of the `client_credentials` grant:

1. Create a confidential client via `adapter.create_client()`
2. Obtain an access token (`POST /oauth2/token`, `grant_type=client_credentials`)
3. Introspect the token (`POST /oauth2/introspect`)
4. Revoke the token (`POST /oauth2/revoke`)
5. Confirm the token is inactive after revocation

Run as a standalone script (no browser required):

```bash
uv run python -m examples.client_credentials
```

Or mount as a server:

```bash
uv run uvicorn examples.client_credentials:app --reload --port 8002
```

---

### `mcp_resource_server.py` — MCP resource server

Demonstrates the Model Context Protocol (MCP) OAuth integration pattern using two apps:

- **`auth_server`** (port 8000) — the authorization server
- **`resource_app`** (port 8001) — a protected resource server that:
  - Serves `/.well-known/oauth-protected-resource` (RFC 8707) so MCP clients can discover the auth server
  - Validates Bearer tokens locally with `verify_access_token_for_resource()`
  - Uses `@mcp_middleware` to attach correct `WWW-Authenticate` headers to 401 responses

```bash
# Terminal 1
uv run uvicorn examples.mcp_resource_server:auth_server --port 8000

# Terminal 2
uv run uvicorn examples.mcp_resource_server:resource_app --port 8001
```

Key endpoints on the resource server:

| Path | Description |
|---|---|
| `/.well-known/oauth-protected-resource` | MCP discovery |
| `GET /api/tools` | Protected — requires `tools:read` scope |
| `GET /api/tools/{name}/invoke` | Protected — requires `tools:write` scope |
| `GET /api/public` | Unprotected health check |

---

### `trusted_clients.py` — Trusted clients + pairwise subjects

Two closely related features:

**`cached_trusted_clients`** — declare first-party clients (web app, mobile app,
internal dashboard) in code at deploy time.  They bypass the database for reads and
cannot be deleted through the management API.

**`pairwise_secret`** — each client sees a different, opaque `sub` value for the same
user.  Prevents cross-client user correlation.

```bash
uv run uvicorn examples.trusted_clients:app --reload --port 8003
# GET http://localhost:8003/info  — shows configured trusted clients
# GET http://localhost:8003/dev-login?user=alice  — set session cookie
```

---

### `dynamic_registration.py` — RFC 7591 dynamic client registration

Lets third-party applications register themselves as OAuth clients at runtime via
`POST /oauth2/register`.  Shows:

- `allow_dynamic_client_registration=True`
- `client_registration_allowed_scopes` — scope allow-list for registered clients
- `client_registration_default_scopes` — scopes assigned when the request omits `scope`
- `client_registration_client_secret_expiration` — secret TTL in seconds
- Authenticated vs unauthenticated registration modes
- Request/response shape via `/example/registration-request` and `/example/registration-response`

```bash
uv run uvicorn examples.dynamic_registration:app --reload --port 8004

# Register a client:
curl -X POST http://localhost:8004/oauth2/register \
  -H "Content-Type: application/json" \
  -b "session_token=dev-token" \
  -d '{
    "client_name": "My App",
    "redirect_uris": ["https://myapp.example.com/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "scope": "openid profile email"
  }'
```

---

### `postgres_production.py` — PostgreSQL + production configuration

Production template covering:

- `asyncpg` connection with pool size tuning (`pool_size`, `max_overflow`, `pool_pre_ping`)
- RSA keys loaded from environment variables
- `store_client_secret="encrypted"` mode (AES-GCM) for recoverable secrets
- `TokenPrefixConfig` for log-friendly token prefixes (`at_`, `rt_`, `cs_`)
- `RateLimitConfig` with custom per-endpoint limits
- `client_privileges` hook for admin endpoint RBAC
- Alembic migration notes
- Production `uvicorn` launch command

```bash
# Set required env vars first:
export DATABASE_URL="postgresql+asyncpg://user:pass@localhost:5432/mydb"
export OAUTH_PRIVATE_KEY="$(cat private.pem)"
export OAUTH_PUBLIC_KEY="$(cat public.pem)"
export OAUTH_ISSUER="https://auth.example.com"
export PAIRWISE_SECRET="$(openssl rand -hex 20)"

uv run uvicorn examples.postgres_production:app --host 0.0.0.0 --port 8000
```

---

## Common patterns

### Implementing `get_current_user`

The library calls `get_current_user(request)` on every protected endpoint.
Return a stable unique identifier for the user, or raise any exception to signal
"not authenticated":

```python
async def get_current_user(request: Request) -> str:
    token = request.cookies.get("session_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    # Validate token with your own logic
    user_id = validate_session_token(token)
    return user_id
```

### Implementing `get_current_session`

Return an object with `.id` (session ID) and `.user_id` attributes:

```python
class Session:
    def __init__(self, session_id: str, user_id: str) -> None:
        self.id = session_id
        self.user_id = user_id

async def get_current_session(request: Request) -> Session:
    token = request.cookies.get("session_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = validate_session_token(token)
    return Session(session_id=token, user_id=user_id)
```

### Completing the authorization code flow

After the user logs in, redirect back to `/oauth2/continue?q=<blob>` where
`<blob>` is the signed state string that was passed to your login page as `?q=`:

```python
@app.post("/login/submit")
async def login_submit(q: str = Form(""), ...) -> RedirectResponse:
    # ... validate credentials, create session ...
    return RedirectResponse(url=f"/oauth2/continue?q={q}", status_code=303)
```

The consent page works identically — after the user accepts or denies, POST to
`/oauth2/consent` with `accepted=true` (or `false`) and `q=<blob>`.
