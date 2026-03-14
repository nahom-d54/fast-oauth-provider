"""MCP (Model Context Protocol) support — WWW-Authenticate helper."""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from ..jwt_utils import verify_jwt
from ..types import ResourceServerMetadata


def mcp_middleware(handler: Callable) -> Callable:
    """
    Wraps a route handler. On 401 responses, attaches:
    WWW-Authenticate: Bearer resource_metadata="<url>/.well-known/oauth-protected-resource"
    """
    import functools

    @functools.wraps(handler)
    async def wrapper(request: Request, *args, **kwargs):
        response = await handler(request, *args, **kwargs)
        if hasattr(response, "status_code") and response.status_code == 401:
            base_url = str(request.base_url).rstrip("/")
            resource_meta_url = f"{base_url}/.well-known/oauth-protected-resource"
            response.headers["WWW-Authenticate"] = (
                f'Bearer resource_metadata="{resource_meta_url}"'
            )
        return response

    return wrapper


async def get_protected_resource_metadata(
    resource_url: str,
    auth_server_url: str,
    overrides: Optional[dict[str, Any]] = None,
) -> ResourceServerMetadata:
    """Returns RFC8707 protected resource metadata."""
    meta: dict[str, Any] = {
        "resource": resource_url,
        "authorization_servers": [auth_server_url],
        "bearer_methods_supported": ["header"],
    }
    if overrides:
        meta.update(overrides)
    return ResourceServerMetadata(**meta)


async def verify_access_token_for_resource(
    token: Optional[str],
    jwks_url: str,
    audience: str,
    issuer: str,
    scopes: Optional[list[str]] = None,
    public_key: Optional[str] = None,
) -> dict[str, Any]:
    """Local JWT verification for resource servers."""
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not public_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No public key configured for token verification",
        )

    try:
        claims = verify_jwt(
            token, public_key, algorithms=["RS256"], audience=audience, issuer=issuer
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    # Check expiry
    exp = claims.get("exp", 0)
    if exp and exp < time.time():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check scopes if required
    if scopes:
        token_scopes = set(claims.get("scope", "").split())
        missing = set(scopes) - token_scopes
        if missing:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required scopes: {missing}",
            )

    return claims


def make_protected_resource_metadata_router(
    resource_url: str,
    auth_server_url: str,
) -> APIRouter:
    """Creates a router that serves /.well-known/oauth-protected-resource."""
    router = APIRouter()

    @router.get("/.well-known/oauth-protected-resource")
    async def protected_resource_metadata():
        meta = await get_protected_resource_metadata(resource_url, auth_server_url)
        return JSONResponse(meta.model_dump(exclude_none=True))

    return router
