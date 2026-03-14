"""FastAPI dependencies shared across endpoints."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import OAuthOptions
from .database import StorageAdapter

# ---------------------------------------------------------------------------
# Dependency helpers (injected by provider factory)
# ---------------------------------------------------------------------------

_bearer = HTTPBearer(auto_error=False)


def make_get_client_dependency(
    adapter: StorageAdapter,
    options: OAuthOptions,
):
    """Returns a FastAPI dependency that resolves a client from a request."""
    from .schema import OAuthClient

    async def get_client(
        request: Request,
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    ) -> Optional[OAuthClient]:
        return None  # Overridden per-endpoint as needed

    return get_client


def get_base_url(request: Request) -> str:
    """Derive the base URL (scheme + host) from the current request."""
    return str(request.base_url).rstrip("/")


def get_issuer(options: OAuthOptions, base_url: str) -> str:
    return options.issuer or base_url


# ---------------------------------------------------------------------------
# Client authentication helper
# ---------------------------------------------------------------------------


async def authenticate_client(
    request: Request,
    adapter: StorageAdapter,
    options: OAuthOptions,
) -> Any:
    """
    Authenticate an OAuth client via:
    1. HTTP Basic (client_id:client_secret)
    2. POST body (client_id + client_secret)
    3. Public client (no secret required)

    Returns the client row or raises HTTPException.
    """
    from .crypto import verify_client_secret, decrypt_client_secret

    client_id: Optional[str] = None
    client_secret: Optional[str] = None

    # Try Authorization: Basic header
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        import base64

        try:
            decoded = base64.b64decode(auth_header[6:]).decode()
            client_id, _, client_secret = decoded.partition(":")
        except Exception:
            pass

    # Fall back to form body
    if not client_id:
        try:
            form = await request.form()
            client_id = form.get("client_id")  # type: ignore
            client_secret = form.get("client_secret")  # type: ignore
        except Exception:
            pass

    if not client_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing client_id"
        )

    # Check trusted clients first (TTL cache)
    if options.cached_trusted_clients:
        trusted = options.cached_trusted_clients.get(client_id)
        if trusted:
            if trusted.client_secret and client_secret:
                if trusted.client_secret != client_secret:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid client_secret",
                    )
            return trusted

    client = await adapter.find_client(client_id)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Unknown client"
        )

    if client.disabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Client is disabled"
        )

    if client.client_secret and not client.public:
        if not client_secret:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="client_secret required",
            )
        # Verify secret based on storage mode
        store_mode = options.store_client_secret
        stored = client.client_secret
        if store_mode == "encrypted" and options.encryption_key:
            try:
                stored = decrypt_client_secret(stored, options.encryption_key)
            except Exception:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid client_secret",
                )
            if stored != client_secret:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid client_secret",
                )
        elif not verify_client_secret(client_secret, stored):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid client_secret",
            )

    return client
