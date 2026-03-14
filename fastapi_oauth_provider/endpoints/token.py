"""POST /oauth2/token — Token endpoint."""

from __future__ import annotations

import time
from typing import Callable

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from ..config import OAuthOptions
from ..crypto import verify_code_challenge
from ..database import StorageAdapter
from ..dependencies import authenticate_client, get_base_url, get_issuer
from ..tokens import (
    consume_auth_code,
    issue_id_token,
    issue_jwt_access_token,
    issue_opaque_access_token,
    issue_refresh_token,
    rotate_refresh_token,
)


def make_token_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
    private_key: str,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/token")
    async def token(request: Request):
        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)

        # Parse form
        form = await request.form()
        grant_type = form.get("grant_type", "")

        if grant_type == "authorization_code":
            return await _handle_authorization_code(
                request, form, adapter, options, issuer, private_key, public_key
            )
        elif grant_type == "client_credentials":
            return await _handle_client_credentials(
                request, form, adapter, options, issuer, private_key
            )
        elif grant_type == "refresh_token":
            return await _handle_refresh_token(
                request, form, adapter, options, issuer, private_key, public_key
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported grant_type: {grant_type}",
            )

    return router


async def _handle_authorization_code(
    request, form, adapter, options, issuer, private_key, public_key
):

    client = await authenticate_client(request, adapter, options)
    client_id = (
        client.client_id if hasattr(client, "client_id") else client.get("client_id")
    )

    code = form.get("code")
    redirect_uri = form.get("redirect_uri")
    code_verifier = form.get("code_verifier")

    if not code:
        raise HTTPException(status_code=400, detail="Missing code")

    vv = await consume_auth_code(adapter, code)
    if vv is None:
        raise HTTPException(
            status_code=400, detail="Invalid or expired authorization code"
        )

    if vv.expires_at < int(time.time()):
        raise HTTPException(status_code=400, detail="Authorization code expired")

    if vv.client_id != client_id:
        raise HTTPException(
            status_code=400, detail="code was not issued to this client"
        )

    if redirect_uri and vv.redirect_uri != redirect_uri:
        raise HTTPException(status_code=400, detail="redirect_uri mismatch")

    # PKCE verification
    if vv.code_challenge:
        if not code_verifier:
            raise HTTPException(status_code=400, detail="code_verifier required")
        if not verify_code_challenge(code_verifier, vv.code_challenge):
            raise HTTPException(status_code=400, detail="code_verifier mismatch")

    scopes = vv.scope.split() if vv.scope else []

    # Determine access token type
    if options.disable_jwt_plugin:
        access_token = await issue_opaque_access_token(
            adapter,
            {
                "client_id": client_id,
                "user_id": vv.user_id,
                "session_id": vv.session_id,
                "scopes": scopes,
            },
            expires_in=options.access_token_expires_in,
            prefix=options.prefix.access_token,
        )
        token_type = "opaque"
    else:
        at_claims = {
            "sub": vv.user_id,
            "iss": issuer,
            "aud": issuer,
            "azp": client_id,
            "scope": vv.scope,
            "sid": vv.session_id,
        }
        if options.custom_access_token_claims:
            extra = await options.custom_access_token_claims(at_claims)
            if extra:
                at_claims.update(extra)
        access_token = await issue_jwt_access_token(
            at_claims, private_key, "RS256", options.access_token_expires_in
        )
        token_type = "jwt"

    # Refresh token
    refresh_token = None
    if "offline_access" in scopes:
        refresh_token = await issue_refresh_token(
            adapter,
            {
                "client_id": client_id,
                "user_id": vv.user_id,
                "session_id": vv.session_id,
                "scopes": scopes,
                "auth_time": _dt_from_ts(vv.auth_time),
            },
            expires_in=options.refresh_token_expires_in,
            format_hook=options.format_refresh_token,
            prefix=options.prefix.refresh_token,
        )

    # ID token
    id_token = None
    if "openid" in scopes:
        id_claims = {
            "sub": vv.user_id,
            "iss": issuer,
            "aud": client_id,
            "auth_time": vv.auth_time,
            "sid": vv.session_id,
            "nonce": vv.nonce,
            "acr": vv.acr,
        }
        id_claims = {k: v for k, v in id_claims.items() if v is not None}
        if options.custom_id_token_claims:
            extra = await options.custom_id_token_claims(id_claims)
            if extra:
                id_claims.update(extra)
        if (
            options.disable_jwt_plugin
            and hasattr(client, "client_secret")
            and client.client_secret
        ):
            id_token = await issue_id_token(
                id_claims, client.client_secret, "HS256", options.id_token_expires_in
            )
        else:
            id_token = await issue_id_token(
                id_claims, private_key, "RS256", options.id_token_expires_in
            )

    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": options.access_token_expires_in,
            **({"refresh_token": refresh_token} if refresh_token else {}),
            **({"id_token": id_token} if id_token else {}),
            "scope": vv.scope,
        }
    )


async def _handle_client_credentials(
    request, form, adapter, options, issuer, private_key
):

    client = await authenticate_client(request, adapter, options)
    client_id = (
        client.client_id if hasattr(client, "client_id") else client.get("client_id")
    )
    requested_scope = form.get("scope", "")
    scopes = requested_scope.split() if requested_scope else []

    expires_in = options.m2m_access_token_expires_in

    if options.disable_jwt_plugin:
        access_token = await issue_opaque_access_token(
            adapter,
            {"client_id": client_id, "user_id": None, "scopes": scopes},
            expires_in=expires_in,
            prefix=options.prefix.access_token,
        )
    else:
        at_claims = {
            "sub": client_id,
            "iss": issuer,
            "aud": issuer,
            "azp": client_id,
            "scope": requested_scope,
        }
        if options.custom_access_token_claims:
            extra = await options.custom_access_token_claims(at_claims)
            if extra:
                at_claims.update(extra)
        access_token = await issue_jwt_access_token(
            at_claims, private_key, "RS256", expires_in
        )

    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": expires_in,
            "scope": requested_scope,
        }
    )


async def _handle_refresh_token(
    request, form, adapter, options, issuer, private_key, public_key
):

    client = await authenticate_client(request, adapter, options)
    client_id = (
        client.client_id if hasattr(client, "client_id") else client.get("client_id")
    )
    old_refresh_token = form.get("refresh_token")

    if not old_refresh_token:
        raise HTTPException(status_code=400, detail="Missing refresh_token")

    from ..crypto import hash_token

    old_hash = hash_token(old_refresh_token)
    existing_rt = await adapter.find_refresh_token(old_hash)
    if existing_rt is None:
        raise HTTPException(status_code=400, detail="Invalid refresh_token")

    if existing_rt.client_id != client_id:
        raise HTTPException(
            status_code=400, detail="refresh_token was not issued to this client"
        )

    scopes = existing_rt.scopes

    try:
        new_refresh_token = await rotate_refresh_token(
            adapter,
            old_refresh_token,
            {
                "client_id": client_id,
                "user_id": existing_rt.user_id,
                "session_id": existing_rt.session_id,
                "scopes": scopes,
                "auth_time": existing_rt.auth_time,
            },
            expires_in=options.refresh_token_expires_in,
            format_hook=options.format_refresh_token,
            prefix=options.prefix.refresh_token,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if options.disable_jwt_plugin:
        access_token = await issue_opaque_access_token(
            adapter,
            {
                "client_id": client_id,
                "user_id": existing_rt.user_id,
                "session_id": existing_rt.session_id,
                "scopes": scopes,
            },
            expires_in=options.access_token_expires_in,
            prefix=options.prefix.access_token,
        )
    else:
        at_claims = {
            "sub": existing_rt.user_id,
            "iss": issuer,
            "aud": issuer,
            "azp": client_id,
            "scope": " ".join(scopes),
            "sid": existing_rt.session_id,
        }
        at_claims = {k: v for k, v in at_claims.items() if v is not None}
        access_token = await issue_jwt_access_token(
            at_claims, private_key, "RS256", options.access_token_expires_in
        )

    return JSONResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": options.access_token_expires_in,
            "refresh_token": new_refresh_token,
            "scope": " ".join(scopes),
        }
    )


def _dt_from_ts(ts: int):
    from datetime import datetime, timezone

    return datetime.fromtimestamp(ts, tz=timezone.utc)
