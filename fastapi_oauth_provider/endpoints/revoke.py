"""POST /oauth2/revoke — Token revocation (RFC7009)."""

from __future__ import annotations


from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from ..config import OAuthOptions
from ..crypto import hash_token
from ..database import StorageAdapter
from ..dependencies import authenticate_client
from ..tokens import lookup_token


def make_revoke_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/revoke")
    async def revoke(request: Request):
        client = await authenticate_client(request, adapter, options)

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

        if info is None:
            # RFC7009: respond with 200 even if token not found
            return JSONResponse({})

        token_hash = hash_token(token)

        if info.token_type == "access_token":
            await adapter.revoke_access_token(token_hash)
            # For JWT access tokens the row may not exist in the DB (stateless).
            # Store a revocation marker so lookup_token can detect it.
            if info.claims:  # non-empty claims → was a JWT
                exp_ts = info.claims.get("exp")
                if exp_ts:
                    import time as _time

                    ttl = max(int(exp_ts - _time.time()), 1)
                else:
                    ttl = 86400  # fallback 24 h
                await adapter.store_verification(
                    f"jwt_revoked:{token_hash}",
                    {"revoked": True},
                    ttl,
                )
        elif info.token_type == "refresh_token":
            from datetime import datetime, timezone

            await adapter.revoke_refresh_token(token_hash, datetime.now(timezone.utc))
            # Cascade: revoke access tokens issued with this refresh token
            rt_row = await adapter.find_refresh_token(token_hash)
            if rt_row:
                # Access tokens linked to this refresh token
                from ..schema import OAuthAccessToken
                from sqlalchemy import delete

                async with adapter._factory() as session:
                    await session.execute(
                        delete(OAuthAccessToken).where(
                            OAuthAccessToken.refresh_id == rt_row.id
                        )
                    )
                    await session.commit()

        return JSONResponse({})

    return router
