"""POST /oauth2/introspect — Token introspection (RFC7662)."""

from __future__ import annotations

import time
from datetime import timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from ..config import OAuthOptions
from ..database import StorageAdapter
from ..dependencies import authenticate_client
from ..tokens import lookup_token


def make_introspect_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/introspect")
    async def introspect(request: Request):
        # Authenticate the caller (resource server or client)
        await authenticate_client(request, adapter, options)

        form = await request.form()
        token = form.get("token")
        token_type_hint = form.get("token_type_hint")

        if not token:
            raise HTTPException(status_code=400, detail="Missing token")

        info = await lookup_token(
            adapter,
            token,
            token_type_hint=token_type_hint,
            public_key=public_key if not options.disable_jwt_plugin else None,
            algorithms=["RS256"],
        )

        if info is None or info.is_revoked:
            return JSONResponse({"active": False})

        # Check expiry
        if info.expires_at:
            exp_ts = info.expires_at.replace(tzinfo=timezone.utc).timestamp()
            if exp_ts < time.time():
                return JSONResponse({"active": False})

        response: dict = {
            "active": True,
            "client_id": info.client_id,
            "token_type": info.token_type,
            "scope": " ".join(info.scopes),
        }
        if info.user_id:
            response["sub"] = info.user_id
        if info.expires_at:
            response["exp"] = int(info.expires_at.timestamp())
        if info.session_id:
            response["sid"] = info.session_id
        # Include JWT claims if available
        if info.claims:
            response.update({k: v for k, v in info.claims.items() if k not in response})

        return JSONResponse(response)

    return router
