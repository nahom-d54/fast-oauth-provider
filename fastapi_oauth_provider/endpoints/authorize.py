"""GET /oauth2/authorize — Authorization endpoint."""

from __future__ import annotations

import time
from typing import Any, Callable, Optional
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse

from ..config import OAuthOptions
from ..crypto import sign_query_params
from ..database import StorageAdapter
from ..dependencies import get_base_url


def make_authorize_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.get("/oauth2/authorize")
    async def authorize(
        request: Request,
        response_type: str = "code",
        client_id: str = "",
        redirect_uri: Optional[str] = None,
        scope: Optional[str] = None,
        state: Optional[str] = None,
        nonce: Optional[str] = None,
        prompt: Optional[str] = None,
        max_age: Optional[int] = None,
        code_challenge: Optional[str] = None,
        code_challenge_method: Optional[str] = None,
        login_hint: Optional[str] = None,
        id_token_hint: Optional[str] = None,
        acr_values: Optional[str] = None,
    ):
        base_url = get_base_url(request)

        # Validate response_type
        if response_type != "code":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only response_type=code is supported",
            )

        # Resolve client
        client = await adapter.find_client(client_id)
        if client is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown client_id: {client_id}",
            )

        if client.disabled:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Client is disabled",
            )

        # Validate redirect_uri
        if redirect_uri:
            allowed = getattr(client, "redirect_uris", []) or []
            if redirect_uri not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid redirect_uri",
                )
        else:
            allowed = getattr(client, "redirect_uris", []) or []
            if not allowed:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="No redirect_uri specified and none registered",
                )
            redirect_uri = allowed[0]

        # PKCE validation for public clients or require_pkce clients
        if getattr(client, "public", False) or getattr(client, "require_pkce", True):
            if not code_challenge:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="code_challenge required (PKCE)",
                )
            if code_challenge_method and code_challenge_method.lower() != "s256":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Only S256 code_challenge_method is supported",
                )

        # Build the signed query params that survive the login/consent round-trip
        auth_params: dict[str, Any] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scope or " ".join(options.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method or "S256",
            "response_type": response_type,
            "acr_values": acr_values,
        }
        # Remove None values
        auth_params = {k: v for k, v in auth_params.items() if v is not None}

        secret = _signing_secret(options)
        signed = sign_query_params(auth_params, secret, options.code_expires_in)

        # Determine the current user/session
        try:
            current_user = await get_current_user(request)
        except Exception:
            current_user = None
        try:
            current_session = await get_current_session(request)
        except Exception:
            current_session = None

        prompts = set((prompt or "").split())

        # Prompt handling
        if "none" in prompts:
            if not current_user:
                err_redirect = _error_redirect(redirect_uri, "login_required", state)
                return RedirectResponse(err_redirect)

        if "create" in prompts and options.signup:
            should = await options.signup.should_redirect(request)
            if should:
                url = should if isinstance(should, str) else options.login_page
                return RedirectResponse(f"{url}?q={signed}")

        if "select_account" in prompts and options.select_account:
            should = await options.select_account.should_redirect(request)
            if should:
                url = should if isinstance(should, str) else options.login_page
                return RedirectResponse(f"{url}?q={signed}")

        # If no session or prompt=login, redirect to login
        if not current_user or "login" in prompts:
            return RedirectResponse(f"{options.login_page}?q={signed}")

        # Check consent
        if not getattr(client, "skip_consent", False) and "consent" in prompts:
            return RedirectResponse(f"{options.consent_page}?q={signed}")

        # Check if existing consent covers requested scopes
        requested_scopes = set((scope or " ".join(options.scopes)).split())
        openid_only = requested_scopes <= {"openid"}

        if not getattr(client, "skip_consent", False) and not openid_only:
            existing_consent = await adapter.find_consent(client_id, str(current_user))
            granted = set(existing_consent.scopes) if existing_consent else set()
            if not requested_scopes.issubset(granted):
                return RedirectResponse(f"{options.consent_page}?q={signed}")

        # Auto-issue code (skip consent)
        from ..tokens import store_auth_code
        from ..types import VerificationValue
        import secrets

        code = secrets.token_urlsafe(32)
        auth_time = int(time.time())
        session_id: Optional[str] = None
        if current_session and hasattr(current_session, "id"):
            session_id = str(current_session.id)

        vv = VerificationValue(
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope or " ".join(options.scopes),
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method or "S256",
            nonce=nonce,
            auth_time=auth_time,
            user_id=str(current_user),
            session_id=session_id,
            acr=acr_values,
            expires_at=auth_time + options.code_expires_in,
        )
        await store_auth_code(adapter, code, vv, options.code_expires_in)

        params: dict[str, str] = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}")

    return router


def _signing_secret(options: OAuthOptions) -> str:
    # Use first 32 chars of a stable secret
    if options.pairwise_secret:
        return options.pairwise_secret[:32]
    return "default-signing-secret-change-me"


def _error_redirect(redirect_uri: str, error: str, state: Optional[str] = None) -> str:
    params: dict[str, str] = {"error": error}
    if state:
        params["state"] = state
    return f"{redirect_uri}?{urlencode(params)}"
