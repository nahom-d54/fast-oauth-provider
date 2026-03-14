"""GET /oauth2/userinfo — OIDC UserInfo endpoint."""

from __future__ import annotations

import time
from datetime import timezone
from typing import Callable, Optional

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer

from ..config import OAuthOptions
from ..crypto import compute_pairwise_sub, get_sector_identifier
from ..database import StorageAdapter
from ..tokens import lookup_token

_bearer = HTTPBearer(auto_error=False)


def make_userinfo_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    @router.get("/oauth2/userinfo")
    @router.post("/oauth2/userinfo")
    async def userinfo(request: Request):
        # Extract bearer token
        auth = request.headers.get("authorization", "")
        token: Optional[str] = None
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()

        if not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        info = await lookup_token(
            adapter,
            token,
            token_type_hint="access_token",
            public_key=public_key if not options.disable_jwt_plugin else None,
            algorithms=["RS256"],
        )

        if info is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if info.expires_at:
            exp = info.expires_at.replace(tzinfo=timezone.utc).timestamp()
            if exp < time.time():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Token expired",
                    headers={"WWW-Authenticate": "Bearer"},
                )

        user_id = info.user_id
        if not user_id:
            raise HTTPException(status_code=400, detail="Token has no user subject")

        # Resolve pairwise sub if needed
        sub = user_id
        client = await adapter.find_client(info.client_id)
        if (
            client
            and getattr(client, "subject_type", "public") == "pairwise"
            and options.pairwise_secret
        ):
            redirect_uris = getattr(client, "redirect_uris", []) or []
            sector = get_sector_identifier(redirect_uris)
            sub = compute_pairwise_sub(user_id, sector, options.pairwise_secret)

        claims: dict = {"sub": sub}

        # Include JWT claims if available
        if info.claims:
            for k in (
                "name",
                "given_name",
                "family_name",
                "email",
                "email_verified",
                "picture",
                "locale",
                "updated_at",
            ):
                if k in info.claims:
                    claims[k] = info.claims[k]

        # Custom userinfo claims hook
        if options.custom_userinfo_claims:
            extra = await options.custom_userinfo_claims(
                user_id, info.scopes, info.client_id
            )
            if extra:
                claims.update(extra)

        return JSONResponse(claims)

    return router
