# Contributing

Thank you for your interest in contributing. This document covers how to set up the project locally, the conventions used, and the process for submitting changes.

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Local Setup](#local-setup)
- [Running Tests](#running-tests)
- [Code Style](#code-style)
- [Project Layout](#project-layout)
- [Making Changes](#making-changes)
- [Submitting a Pull Request](#submitting-a-pull-request)
- [Reporting Issues](#reporting-issues)

---

## Prerequisites

- Python 3.11 or 3.12
- [uv](https://docs.astral.sh/uv/) — used for dependency management and running tools

Install `uv` if you don't have it:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

---

## Local Setup

```bash
git clone https://github.com/your-org/fastapi-oauth-provider.git
cd fastapi-oauth-provider

# Create a virtual environment and install all dependencies (including dev extras)
uv sync --all-extras
```

This installs the package in editable mode along with all dev dependencies (`pytest`, `httpx`, `ruff`, `mypy`, `black`, etc.).

---

## Running Tests

```bash
# Run the full test suite
uv run pytest tests/ -q

# Run a specific test file
uv run pytest tests/test_token.py -q

# Run a specific test by name
uv run pytest tests/test_revoke.py -k "test_revoke_access_token" -q

# With coverage report
uv run pytest tests/ --cov=fastapi_oauth_provider --cov-report=term-missing
```

All tests use an in-memory SQLite database and auto-generated RSA key pairs. No external services are required.

---

## Code Style

This project uses **Ruff** for linting, **Black** for formatting, and **mypy** for type checking.

```bash
# Format
uv run black fastapi_oauth_provider/ tests/

# Lint
uv run ruff check fastapi_oauth_provider/ tests/

# Type check
uv run mypy fastapi_oauth_provider/
```

Rules to follow:

- All public functions and classes must have docstrings.
- All new async functions should be `async def` throughout — there are no sync code paths in the library core.
- New endpoints must be added to the lazy router in `provider.py`, not only to the standalone file in `endpoints/`. See the note below.
- Every new feature must include tests in the appropriate `tests/test_*.py` file.

### Important: Where endpoint logic lives

The HTTP routing goes through the lazy routers in `provider.py` (e.g. `_make_lazy_revoke_router`), **not** the standalone `endpoints/*.py` files. The `endpoints/` files are referenced for shared helpers but are not the live code path for most endpoints. Any logic change to an endpoint must be made (or mirrored) in `provider.py`.

---

## Project Layout

```
fastapi_oauth_provider/
├── __init__.py          Public API: oauth_provider(), OAuthOptions, SQLAlchemyAdapter
├── provider.py          Main factory — wires all endpoints into an APIRouter
├── config.py            OAuthOptions and related config models
├── schema.py            SQLAlchemy ORM models (OAuthClient, OAuthAccessToken, ...)
├── database.py          StorageAdapter ABC + SQLAlchemyAdapter
├── dependencies.py      FastAPI Depends helpers
├── crypto.py            Hashing (argon2id), AES-GCM encryption, PKCE, HMAC
├── tokens.py            Token issuance, lookup, rotation, replay-attack detection
├── jwt_utils.py         RS256/EdDSA JWT creation, JWKS generation, verification
├── rate_limit.py        slowapi rate limit factory
├── types.py             All Pydantic request/response models
├── endpoints/           Per-endpoint helpers (authorize, token, introspect, ...)
└── management/          Client and consent CRUD route handlers

tests/
├── conftest.py          Shared fixtures: in-memory DB, key pairs, test clients
├── test_authorize.py
├── test_token.py
├── test_introspect.py
├── test_revoke.py
├── test_register.py
├── test_userinfo.py
├── test_consent.py
├── test_management.py
└── test_mcp.py
```

---

## Making Changes

1. **Open an issue first** for non-trivial changes so the approach can be discussed before implementation.
2. Create a branch from `main`:
   ```bash
   git checkout -b feat/my-feature
   ```
3. Make your changes following the conventions above.
4. Add or update tests. The test suite must pass in full before a PR can be merged.
5. Run the full check suite:
   ```bash
   uv run black fastapi_oauth_provider/ tests/
   uv run ruff check fastapi_oauth_provider/ tests/
   uv run pytest tests/ -q
   ```

### Security-sensitive changes

Changes to `crypto.py`, `tokens.py`, `jwt_utils.py`, or any token endpoint require extra care:

- Do not weaken any default (e.g. PKCE enforcement, argon2id for client secrets).
- Do not add support for `plain` PKCE — S256 only is intentional.
- Replay-attack detection for refresh tokens must not be removed or weakened.
- JWT revocation markers stored in the verification table must respect the token's original TTL.

---

## Submitting a Pull Request

- Target the `main` branch.
- Keep PRs focused — one logical change per PR.
- Fill in the PR description with what changed and why.
- The CI workflow (`.github/workflows/test.yml`) runs on Python 3.11 and 3.12. Both must pass before merge.
- A maintainer will review and may request changes before merging.

---

## Reporting Issues

Please open a GitHub issue with:

- A clear description of the problem or feature request
- Steps to reproduce (for bugs)
- The Python version and library version (`pip show fastapi-oauth-provider`)
- Relevant error output or logs
