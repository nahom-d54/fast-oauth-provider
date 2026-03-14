"""POST /oauth2/continue — Continue auth flow after login/signup/account selection."""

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


def make_continue_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/continue")
    async def continue_flow(request: Request):
        try:
            current_user = await get_current_user(request)
        except Exception:
            raise HTTPException(status_code=401, detail="Not authenticated")

        try:
            current_session = await get_current_session(request)
        except Exception:
            current_session = None

        body = await request.json()
        signed_query: str = body.get("query", "")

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

        client = await adapter.find_client(client_id)
        if client is None:
            raise HTTPException(status_code=400, detail="Unknown client")

        # Check if consent is needed
        if not getattr(client, "skip_consent", False):
            requested_scopes = set(scope.split())
            openid_only = requested_scopes <= {"openid"}
            if not openid_only:
                existing_consent = await adapter.find_consent(
                    client_id, str(current_user)
                )
                granted = set(existing_consent.scopes) if existing_consent else set()
                if not requested_scopes.issubset(granted):
                    # Re-sign with current user context and redirect to consent
                    new_signed = _signing_secret(options)
                    from ..crypto import sign_query_params

                    new_q = sign_query_params(
                        params, new_signed, options.code_expires_in
                    )
                    return RedirectResponse(
                        f"{options.consent_page}?q={new_q}", status_code=302
                    )

        # Issue auth code
        code = secrets.token_urlsafe(32)
        auth_time = int(time.time())
        session_id = None
        if current_session and hasattr(current_session, "id"):
            session_id = str(current_session.id)

        vv = VerificationValue(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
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
