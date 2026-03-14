"""GET /oauth2/end-session — OIDC RP-Initiated Logout."""

from __future__ import annotations

from typing import Callable, Optional

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import RedirectResponse

from ..config import OAuthOptions
from ..database import StorageAdapter
from ..jwt_utils import verify_jwt


def make_logout_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    @router.get("/oauth2/end-session")
    async def end_session(
        request: Request,
        id_token_hint: Optional[str] = None,
        post_logout_redirect_uri: Optional[str] = None,
        state: Optional[str] = None,
        client_id: Optional[str] = None,
    ):
        # Validate id_token_hint if provided
        claims = None
        if id_token_hint:
            try:
                claims = verify_jwt(
                    id_token_hint,
                    public_key,
                    algorithms=["RS256"],
                )
            except Exception:
                # Try HS256 with client secret
                if client_id:
                    client = await adapter.find_client(client_id)
                    if client and client.client_secret:
                        try:
                            from ..jwt_utils import verify_hs256_jwt

                            claims = verify_hs256_jwt(
                                id_token_hint, client.client_secret
                            )
                        except Exception:
                            pass

        # Validate post_logout_redirect_uri
        if post_logout_redirect_uri and client_id:
            client = await adapter.find_client(client_id)
            if client:
                allowed = getattr(client, "post_logout_redirect_uris", []) or []
                if post_logout_redirect_uri not in allowed:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Invalid post_logout_redirect_uri",
                    )

        # Redirect to post_logout_redirect_uri if provided
        if post_logout_redirect_uri:
            from urllib.parse import urlencode

            params: dict[str, str] = {}
            if state:
                params["state"] = state
            redirect_url = post_logout_redirect_uri
            if params:
                redirect_url += f"?{urlencode(params)}"
            return RedirectResponse(redirect_url)

        # Default: redirect to base URL
        base_url = str(request.base_url).rstrip("/")
        return RedirectResponse(base_url)

    return router
