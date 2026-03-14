# AGENTS.md

Guidelines for agentic coding assistants working in this repository.

---

## Commands

```bash
# Install all dependencies (including dev)
uv sync --all-extras

# Run full test suite
uv run pytest tests/ -q --tb=short

# Run a single test file
uv run pytest tests/test_token.py -q

# Run a single test by name
uv run pytest tests/test_revoke.py -k "test_revoke_access_token" -q

# Run with coverage
uv run pytest tests/ --cov=fastapi_oauth_provider --cov-report=term-missing

# Format
uv run black fastapi_oauth_provider/ tests/

# Lint
uv run ruff check fastapi_oauth_provider/ tests/

# Type check
uv run mypy fastapi_oauth_provider/
```

Only `pytest` is enforced in CI. Black, Ruff, and mypy are development tools — run them before submitting a PR.

---

## Critical Architecture: The Lazy Router Pattern

This is the most important thing to understand before editing any endpoint.

**`endpoints/*.py` are NOT the live code paths for most endpoints.** The real handlers are the `_make_lazy_*_router()` closures inside `provider.py`. They exist because RSA keys are not available until the `on_startup` handler fires; the closures close over a `_keys: dict = {}` container that is populated at startup.

| Endpoint | Live code location |
|----------|--------------------|
| `/oauth2/token` | `provider.py` `_make_lazy_token_router` (calls helpers from `endpoints/token.py`) |
| `/oauth2/introspect` | `provider.py` `_make_lazy_introspect_router` |
| `/oauth2/revoke` | `provider.py` `_make_lazy_revoke_router` |
| `/oauth2/userinfo` | `provider.py` `_make_lazy_userinfo_router` |
| `/oauth2/end-session` | `provider.py` `_make_lazy_logout_router` |
| `/.well-known/*` | `provider.py` `_make_lazy_metadata_router` |
| `/oauth2/authorize` | `endpoints/authorize.py` (used directly) |
| `/oauth2/consent` | `endpoints/consent.py` (used directly) |
| Client/consent CRUD | `management/clients.py`, `management/consents.py` (used directly) |

**Rule:** Any logic change to a lazy-router endpoint must be made in `provider.py`, not in `endpoints/`.

---

## Code Style

### Imports

Every source file begins with `from __future__ import annotations` as the first line. Import groups follow the standard order, separated by blank lines:

1. `from __future__ import annotations`
2. Standard library
3. Third-party
4. Local (relative: `.` or `..`)

Deferred imports inside function bodies are used in `provider.py` and lazy-router closures to avoid circular imports or to keep key reads at request time. This is intentional — do not hoist them.

### Type Annotations

- Parameters and return types are annotated on all public functions and ABC methods.
- Inner endpoint closures (e.g. `async def _token(request: Request)`) annotate `request: Request` but may omit return types.
- Both `str | None` (modern) and `Optional[str]` (typing module) coexist — prefer `str | None` for new code since `from __future__ import annotations` is universal.
- Use `dict[str, Any]` for arbitrary data payloads.

### Docstrings

- Module-level docstrings are one-liners: `"""Storage adapter ABC and SQLAlchemy implementation."""`
- Function docstrings are one-liners or short imperative sentences. No Google/NumPy multi-section style (`Args:`, `Returns:`, `Raises:`).
- ORM model classes (`schema.py`) have no docstrings.

### Naming

| Entity | Convention | Example |
|--------|-----------|---------|
| Modules | `snake_case` | `jwt_utils.py`, `rate_limit.py` |
| Classes | `PascalCase` | `StorageAdapter`, `OAuthOptions` |
| Public functions | `snake_case` | `hash_token`, `find_client` |
| Factory functions | `make_*` prefix | `make_token_router` |
| Private lazy wrappers | `_make_lazy_*` | `_make_lazy_token_router` |
| Private helpers | leading `_` | `_signing_secret`, `_check_admin` |
| Constants | `UPPER_SNAKE_CASE` | `TEST_DB_URL`, `DEFAULT_LIMITS` |
| Module-level singletons | lowercase with leading `_` | `_ph` (argon2 PasswordHasher) |
| SQLAlchemy models | `OAuth` prefix + `PascalCase` | `OAuthClient`, `OAuthRefreshToken` |
| Table names | `snake_case` | `"oauth_clients"` |

`continue_.py` uses a trailing underscore to avoid the `continue` keyword. `OAuthClient.metadata_` uses a trailing underscore to avoid SQLAlchemy's reserved `metadata` attribute.

### Error Handling

- Endpoint logic raises `HTTPException` (from FastAPI) directly — no custom exception classes.
- Use `status.HTTP_*` constants from `fastapi` in preference to bare integers for new code.
- Internal/crypto-layer errors raise `ValueError`, which is caught at the endpoint layer and re-raised as `HTTPException(status_code=400, ...)`.
- Use `except Exception` only as a fallback for non-critical failures where the correct behavior is to return `None` or `False`, not to propagate.

```python
# Good — internal layer
raise ValueError("Replay attack detected")

# Good — endpoint layer
except ValueError as exc:
    raise HTTPException(status_code=400, detail=str(exc))

# Acceptable — truly optional hint, failure is safe to swallow
except Exception:
    pass
```

### Async Conventions

- All I/O-touching functions are `async def`. Pure computation (hashing, PKCE, encoding) is synchronous.
- `SQLAlchemyAdapter` uses `async with self._session() as session:` in each method independently — no shared session state.
- No `asyncio.gather` or concurrent awaits — all calls are sequential `await`.
- The factory/closure pattern is used for dependency injection, **not** `FastAPI.Depends()`. Options and adapters are captured in the closure at mount time; `get_current_user` and `get_current_session` are callables passed in by the library consumer.

---

## Project Conventions

### Token Storage

Tokens are never stored in plaintext. All access tokens, refresh tokens, and auth codes are stored as `hash_token(raw)` — SHA-256, base64url-encoded without padding. JWT access token revocation stores a `jwt_revoked:{hash}` marker in the verification table with the token's original TTL.

### Auth Code State

OAuth authorize state (client_id, redirect_uri, PKCE, nonce, etc.) is serialized into a HMAC-SHA256 signed, base64url-encoded blob (`sign_query_params`) passed as `?q=<blob>` through login and consent redirects. Verified on return via `verify_signed_query_params`. This avoids a DB round-trip for auth request state.

### Refresh Token Rotation & Replay Detection

Old refresh tokens are marked `revoked=<datetime>` and never deleted. A second use of a revoked token triggers full token wipe for that `user_id` + `client_id` pair and raises `ValueError("Replay attack detected")`.

### Database Schema

- All PKs are string UUIDs (`String(36)`), generated via `default=lambda: str(uuid.uuid4())`.
- JSON columns store Python lists/dicts directly using SQLAlchemy's `JSON` type.
- `created_at`/`updated_at` default to `func.now()`.

### Public API Surface

Only symbols listed in `fastapi_oauth_provider/__init__.py` `__all__` are part of the public API. All internal modules (`tokens`, `crypto`, `jwt_utils`, `schema`) are importable but not officially supported.

---

## Test Conventions

- All tests are `async def`. `asyncio_mode = "auto"` in `pyproject.toml` makes `@pytest.mark.asyncio` unnecessary, but it still appears on many tests — this is redundant and harmless.
- Async fixtures use `@pytest_asyncio.fixture`, not `@pytest.fixture`.
- `test_crypto.py` uses class-based grouping (`class TestHashToken:`) with sync `def` methods because the functions under test are synchronous. All other test files use module-level `async def` functions.
- Assertions use plain `assert`. Include `resp.text` in the assertion message for HTTP tests: `assert resp.status_code == 200, resp.text`.
- Helper functions (`create_confidential_client`, `create_public_client`, `make_pkce_pair`) live in `conftest.py` and are imported directly by test files — they are not fixtures.
- The test `app` fixture manually fires startup handlers after building the app:
  ```python
  for handler in application.router.on_startup:
      await handler()
  ```
  This is required because `httpx.AsyncClient` with `ASGITransport` does not trigger lifespan events by default.

---

## Adding New Endpoints

1. Create or update the helper logic in `endpoints/<name>.py`.
2. Add the live route as a `_make_lazy_*_router` closure in `provider.py` and include it via `router.include_router(...)`.
3. Add tests in `tests/test_<name>.py` using the existing fixture chain (`client`, `adapter`, `options`).
4. If the endpoint requires JWT keys, it must be a lazy router — read from `_keys["private"]` / `_keys["public"]` inside the inner `async def` handler, not at router construction time.
