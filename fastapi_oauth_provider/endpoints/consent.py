"""POST /oauth2/consent — Accept or deny consent."""

from __future__ import annotations

import secrets
import time
from typing import Callable
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from ..config import OAuthOptions
from ..crypto import verify_signed_query_params
from ..database import StorageAdapter
from ..tokens import store_auth_code
from ..types import VerificationValue
from ..endpoints.authorize import _signing_secret


def make_consent_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/consent")
    async def consent(request: Request):
        try:
            current_user = await get_current_user(request)
        except Exception:
            raise HTTPException(status_code=401, detail="Not authenticated")

        try:
            current_session = await get_current_session(request)
        except Exception:
            current_session = None

        body = await request.json()
        accepted: bool = body.get("accepted", False)
        signed_query: str = body.get("query", "")
        selected_scopes: list[str] = body.get("scopes", [])

        if not signed_query:
            raise HTTPException(status_code=400, detail="Missing query parameter")

        secret = _signing_secret(options)
        try:
            params = verify_signed_query_params(signed_query, secret)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        scope = params.get("scope", "")
        state = params.get("state")
        nonce = params.get("nonce")
        code_challenge = params.get("code_challenge")
        code_challenge_method = params.get("code_challenge_method", "S256")
        acr_values = params.get("acr_values")

        if not accepted:
            err_params: dict[str, str] = {"error": "access_denied"}
            if state:
                err_params["state"] = state
            return RedirectResponse(f"{redirect_uri}?{urlencode(err_params)}")

        # Store consent
        consented_scopes = selected_scopes or scope.split()
        await adapter.upsert_consent(client_id, str(current_user), consented_scopes)

        # Issue auth code
        code = secrets.token_urlsafe(32)
        auth_time = int(time.time())
        session_id = None
        if current_session and hasattr(current_session, "id"):
            session_id = str(current_session.id)

        vv = VerificationValue(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=" ".join(consented_scopes),
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            nonce=nonce,
            auth_time=auth_time,
            user_id=str(current_user),
            session_id=session_id,
            acr=acr_values,
            expires_at=auth_time + options.code_expires_in,
        )
        await store_auth_code(adapter, code, vv, options.code_expires_in)

        redirect_params: dict[str, str] = {"code": code}
        if state:
            redirect_params["state"] = state
        return RedirectResponse(
            f"{redirect_uri}?{urlencode(redirect_params)}", status_code=302
        )

    return router
