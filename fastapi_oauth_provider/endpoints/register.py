"""POST /oauth2/register — Dynamic Client Registration (RFC7591)."""

from __future__ import annotations

import time
import uuid
from typing import Callable, Optional

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from ..config import OAuthOptions
from ..crypto import generate_random_token, hash_client_secret
from ..database import StorageAdapter
from ..types import DynamicRegistrationRequest


def make_register_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.post("/oauth2/register")
    async def register(request: Request):
        if not options.allow_dynamic_client_registration:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Dynamic client registration is disabled",
            )

        # Authenticate if required
        current_user = None
        if not options.allow_unauthenticated_client_registration:
            try:
                current_user = await get_current_user(request)
            except Exception:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required for client registration",
                )

        body = await request.json()
        try:
            reg = DynamicRegistrationRequest(**body)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid request: {exc}")

        # Validate scopes
        requested_scopes = reg.scope.split() if reg.scope else []
        allowed_scopes = options.client_registration_allowed_scopes
        if allowed_scopes:
            invalid = [s for s in requested_scopes if s not in allowed_scopes]
            if invalid:
                raise HTTPException(
                    status_code=400,
                    detail=f"Scopes not allowed: {invalid}",
                )

        scopes = requested_scopes or (
            options.client_registration_default_scopes or list(options.scopes)
        )

        # Generate client_id
        if options.generate_client_id:
            client_id = await options.generate_client_id()
        else:
            client_id = str(uuid.uuid4())

        # Generate client_secret (not for public clients)
        is_public = (reg.token_endpoint_auth_method or "") == "none"
        client_secret_raw: Optional[str] = None
        client_secret_stored: Optional[str] = None
        if not is_public:
            if options.generate_client_secret:
                client_secret_raw = await options.generate_client_secret()
            else:
                client_secret_raw = generate_random_token(32)

            # Store it
            store_mode = options.store_client_secret
            if store_mode == "hashed":
                client_secret_stored = hash_client_secret(client_secret_raw)
            elif store_mode == "encrypted" and options.encryption_key:
                from ..crypto import encrypt_client_secret

                client_secret_stored = encrypt_client_secret(
                    client_secret_raw, options.encryption_key
                )
            else:
                client_secret_stored = client_secret_raw

        # Compute secret expiry
        secret_expires_at: Optional[int] = None
        if options.client_registration_client_secret_expiration:
            secret_expires_at = (
                int(time.time()) + options.client_registration_client_secret_expiration
            )

        client_data = {
            "client_id": client_id,
            "client_secret": client_secret_stored,
            "name": reg.client_name,
            "icon": reg.logo_uri,
            "uri": reg.client_uri,
            "tos": reg.tos_uri,
            "policy": reg.policy_uri,
            "redirect_uris": reg.redirect_uris,
            "scopes": scopes,
            "grant_types": reg.grant_types or ["authorization_code"],
            "response_types": reg.response_types or ["code"],
            "token_endpoint_auth_method": reg.token_endpoint_auth_method
            or ("none" if is_public else "client_secret_basic"),
            "subject_type": reg.subject_type or "public",
            "contacts": reg.contacts or [],
            "software_id": reg.software_id,
            "software_version": reg.software_version,
            "software_statement": reg.software_statement,
            "public": is_public,
            "skip_consent": False,
            "enable_end_session": True,
            "require_pkce": True,
            "client_id_issued_at": int(time.time()),
            "client_secret_expires_at": secret_expires_at,
            "user_id": str(current_user) if current_user else None,
        }

        client_obj = await adapter.create_client(client_data)

        response: dict = {
            "client_id": client_id,
            "client_id_issued_at": client_data["client_id_issued_at"],
            "redirect_uris": reg.redirect_uris,
            "grant_types": client_data["grant_types"],
            "response_types": client_data["response_types"],
            "token_endpoint_auth_method": client_data["token_endpoint_auth_method"],
        }
        if client_secret_raw:
            response["client_secret"] = client_secret_raw
        if secret_expires_at:
            response["client_secret_expires_at"] = secret_expires_at
        else:
            response["client_secret_expires_at"] = 0

        return JSONResponse(response, status_code=201)

    return router
