"""Client CRUD management endpoints."""

from __future__ import annotations

import time
from typing import Any, Callable, Optional

from fastapi import APIRouter, HTTPException, Request

from ..config import OAuthOptions
from ..crypto import (
    encrypt_client_secret,
    generate_random_token,
    hash_client_secret,
)
from ..database import StorageAdapter
from ..types import (
    OAuthClientAdminCreate,
    OAuthClientAdminUpdate,
    OAuthClientCreate,
    OAuthClientPublicResponse,
    OAuthClientResponse,
    OAuthClientUpdate,
)


def make_client_management_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------------
    # Admin: create client (full field set)
    # ------------------------------------------------------------------

    @router.post("/admin/oauth2/create-client", status_code=201)
    async def admin_create_client(request: Request):
        await _check_admin(request, get_current_user, options)
        body = await request.json()
        data = OAuthClientAdminCreate(**body)
        client_data = _prepare_client_data(data.model_dump(), options, is_admin=True)
        client = await adapter.create_client(client_data)
        return _client_response(client)

    # ------------------------------------------------------------------
    # User: create client (no server-only fields)
    # ------------------------------------------------------------------

    @router.post("/oauth2/create-client", status_code=201)
    async def create_client(request: Request):
        try:
            current_user = await get_current_user(request)
        except Exception:
            raise HTTPException(status_code=401, detail="Not authenticated")

        body = await request.json()
        data = OAuthClientCreate(**body)
        client_data = _prepare_client_data(data.model_dump(), options, is_admin=False)
        client_data["user_id"] = str(current_user)

        # Handle client reference hook
        if options.client_reference:
            ref = await options.client_reference(request)
            if ref:
                client_data["reference_id"] = ref

        client = await adapter.create_client(client_data)
        return _client_response(client)

    # ------------------------------------------------------------------
    # Get client (owner / reference check)
    # ------------------------------------------------------------------

    @router.get("/oauth2/get-client")
    async def get_client(request: Request, client_id: str):
        current_user = await _require_user(request, get_current_user)
        client = await _get_client_owned(adapter, client_id, str(current_user), options)
        return _client_response(client)

    # ------------------------------------------------------------------
    # Public client (no auth needed)
    # ------------------------------------------------------------------

    @router.get("/oauth2/public-client")
    async def public_client(request: Request, client_id: str):
        client = await adapter.find_client(client_id)
        if client is None:
            raise HTTPException(status_code=404, detail="Client not found")
        return OAuthClientPublicResponse(
            client_id=client.client_id,
            name=client.name,
            icon=client.icon,
            uri=client.uri,
            tos=client.tos,
            policy=client.policy,
        )

    # ------------------------------------------------------------------
    # Get all clients for user / reference
    # ------------------------------------------------------------------

    @router.get("/oauth2/get-clients")
    async def get_clients(request: Request):
        current_user = await _require_user(request, get_current_user)
        clients = await adapter.find_many_clients({"user_id": str(current_user)})
        return [_client_response(c) for c in clients]

    # ------------------------------------------------------------------
    # Admin: update client
    # ------------------------------------------------------------------

    @router.patch("/admin/oauth2/update-client")
    async def admin_update_client(request: Request, client_id: str):
        await _check_admin(request, get_current_user, options)
        body = await request.json()
        data = OAuthClientAdminUpdate(**body)
        update_data = {k: v for k, v in data.model_dump(exclude_none=True).items()}
        client = await adapter.update_client(client_id, update_data)
        return _client_response(client)

    # ------------------------------------------------------------------
    # User: update client
    # ------------------------------------------------------------------

    @router.post("/oauth2/update-client")
    async def update_client(request: Request, client_id: str):
        current_user = await _require_user(request, get_current_user)
        await _get_client_owned(adapter, client_id, str(current_user), options)
        body = await request.json()
        data = OAuthClientUpdate(**body)
        update_data = {k: v for k, v in data.model_dump(exclude_none=True).items()}
        client = await adapter.update_client(client_id, update_data)
        return _client_response(client)

    # ------------------------------------------------------------------
    # Rotate client secret
    # ------------------------------------------------------------------

    @router.post("/oauth2/client/rotate-secret")
    async def rotate_secret(request: Request, client_id: str):
        current_user = await _require_user(request, get_current_user)
        await _get_client_owned(adapter, client_id, str(current_user), options)

        new_secret_raw = generate_random_token(32)
        store_mode = options.store_client_secret
        if store_mode == "hashed":
            stored = hash_client_secret(new_secret_raw)
        elif store_mode == "encrypted" and options.encryption_key:
            stored = encrypt_client_secret(new_secret_raw, options.encryption_key)
        else:
            stored = new_secret_raw

        await adapter.update_client(client_id, {"client_secret": stored})
        return {"client_secret": new_secret_raw}

    # ------------------------------------------------------------------
    # Delete client
    # ------------------------------------------------------------------

    @router.post("/oauth2/delete-client")
    async def delete_client(request: Request, client_id: str):
        current_user = await _require_user(request, get_current_user)
        # Block deletion of trusted clients
        if (
            options.cached_trusted_clients
            and client_id in options.cached_trusted_clients
        ):
            raise HTTPException(
                status_code=403, detail="Cannot delete a trusted client"
            )
        await _get_client_owned(adapter, client_id, str(current_user), options)
        await adapter.delete_client(client_id)
        return {"deleted": True}

    return router


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _check_admin(
    request: Request, get_current_user: Callable, options: OAuthOptions
):
    """Check admin privileges via the client_privileges hook."""
    if not options.client_privileges:
        raise HTTPException(status_code=403, detail="Admin access not configured")
    try:
        current_user = await get_current_user(request)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")
    is_admin = await options.client_privileges(request, current_user)
    if not is_admin:
        raise HTTPException(status_code=403, detail="Insufficient privileges")


async def _require_user(request: Request, get_current_user: Callable) -> Any:
    try:
        return await get_current_user(request)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")


async def _get_client_owned(
    adapter: StorageAdapter,
    client_id: str,
    user_id: str,
    options: OAuthOptions,
) -> Any:
    client = await adapter.find_client(client_id)
    if client is None:
        raise HTTPException(status_code=404, detail="Client not found")
    client_user_id = getattr(client, "user_id", None)
    client_ref_id = getattr(client, "reference_id", None)
    if client_user_id != user_id and client_ref_id != user_id:
        raise HTTPException(status_code=403, detail="Access denied")
    return client


def _prepare_client_data(
    data: dict[str, Any], options: OAuthOptions, is_admin: bool
) -> dict[str, Any]:
    import uuid as _uuid

    client_id = data.pop("client_id", None) or (
        str(_uuid.uuid4()) if not options.generate_client_id else None
    )

    secret_raw: Optional[str] = None
    if not data.get("public", False):
        secret_raw = generate_random_token(32)

    secret_stored: Optional[str] = None
    if secret_raw:
        store_mode = options.store_client_secret
        if store_mode == "hashed":
            secret_stored = hash_client_secret(secret_raw)
        elif store_mode == "encrypted" and options.encryption_key:
            secret_stored = encrypt_client_secret(secret_raw, options.encryption_key)
        else:
            secret_stored = secret_raw

    result: dict[str, Any] = {
        "client_id": client_id or str(_uuid.uuid4()),
        "client_secret": secret_stored,
        "client_id_issued_at": int(time.time()),
    }
    # Copy safe fields
    safe_fields = [
        "name",
        "icon",
        "uri",
        "tos",
        "policy",
        "redirect_uris",
        "post_logout_redirect_uris",
        "scopes",
        "grant_types",
        "response_types",
        "token_endpoint_auth_method",
        "subject_type",
        "contacts",
        "software_id",
        "software_version",
        "public",
        "skip_consent",
        "enable_end_session",
        "require_pkce",
        "user_id",
        "reference_id",
        "metadata",
    ]
    if is_admin:
        safe_fields += ["type", "disabled", "client_secret_expires_at"]

    for field in safe_fields:
        val = data.get(field)
        if val is not None:
            result[field] = val

    # Defaults
    result.setdefault("redirect_uris", [])
    result.setdefault("post_logout_redirect_uris", [])
    result.setdefault("scopes", list(options.scopes))
    result.setdefault("grant_types", ["authorization_code"])
    result.setdefault("response_types", ["code"])
    result.setdefault("token_endpoint_auth_method", "client_secret_basic")
    result.setdefault("subject_type", "public")
    result.setdefault("contacts", [])
    result.setdefault("public", False)
    result.setdefault("skip_consent", False)
    result.setdefault("enable_end_session", True)
    result.setdefault("require_pkce", True)
    result.setdefault("disabled", False)

    return result


def _client_response(client) -> dict[str, Any]:
    """Convert ORM row to response dict (never includes client_secret)."""
    return OAuthClientResponse(
        id=client.id,
        client_id=client.client_id,
        name=client.name,
        icon=client.icon,
        uri=client.uri,
        tos=client.tos,
        policy=client.policy,
        redirect_uris=client.redirect_uris or [],
        post_logout_redirect_uris=client.post_logout_redirect_uris or [],
        scopes=client.scopes or [],
        grant_types=client.grant_types or [],
        response_types=client.response_types or [],
        token_endpoint_auth_method=client.token_endpoint_auth_method
        or "client_secret_basic",
        type=client.type,
        public=client.public,
        subject_type=client.subject_type or "public",
        contacts=client.contacts or [],
        software_id=client.software_id,
        software_version=client.software_version,
        software_statement=client.software_statement,
        skip_consent=client.skip_consent,
        enable_end_session=client.enable_end_session,
        disabled=client.disabled,
        require_pkce=client.require_pkce,
        client_id_issued_at=client.client_id_issued_at,
        client_secret_expires_at=client.client_secret_expires_at,
        user_id=client.user_id,
        reference_id=client.reference_id,
        metadata=client.metadata_,
        created_at=client.created_at,
        updated_at=client.updated_at,
    ).model_dump(mode="json")
