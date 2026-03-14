"""Consent management endpoints."""

from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, HTTPException, Request

from ..config import OAuthOptions
from ..database import StorageAdapter
from ..types import OAuthConsentResponse


def make_consent_management_router(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.get("/oauth2/get-consent")
    async def get_consent(request: Request, client_id: str):
        current_user = await _require_user(request, get_current_user)
        consent = await adapter.find_consent(client_id, str(current_user))
        if consent is None:
            raise HTTPException(status_code=404, detail="Consent not found")
        return _consent_response(consent)

    @router.get("/oauth2/get-consents")
    async def get_consents(request: Request):
        current_user = await _require_user(request, get_current_user)
        from ..schema import OAuthConsent
        from sqlalchemy import select

        async with adapter._factory() as session:
            result = await session.execute(
                select(OAuthConsent).where(OAuthConsent.user_id == str(current_user))
            )
            consents = result.scalars().all()
        return [_consent_response(c) for c in consents]

    @router.post("/oauth2/update-consent")
    async def update_consent(request: Request):
        current_user = await _require_user(request, get_current_user)
        body = await request.json()
        client_id = body.get("client_id")
        scopes = body.get("scopes", [])
        if not client_id:
            raise HTTPException(status_code=400, detail="Missing client_id")
        await adapter.upsert_consent(client_id, str(current_user), scopes)
        consent = await adapter.find_consent(client_id, str(current_user))
        return _consent_response(consent)

    @router.post("/oauth2/delete-consent")
    async def delete_consent(request: Request):
        current_user = await _require_user(request, get_current_user)
        body = await request.json()
        consent_id = body.get("id")
        client_id = body.get("client_id")

        if not consent_id and not client_id:
            raise HTTPException(status_code=400, detail="Missing id or client_id")

        if consent_id:
            # Verify ownership
            from ..schema import OAuthConsent
            from sqlalchemy import select

            async with adapter._factory() as session:
                result = await session.execute(
                    select(OAuthConsent).where(OAuthConsent.id == consent_id)
                )
                consent = result.scalar_one_or_none()
            if consent is None:
                raise HTTPException(status_code=404, detail="Consent not found")
            if consent.user_id != str(current_user):
                raise HTTPException(status_code=403, detail="Access denied")
            await adapter.delete_consent(consent_id)
        else:
            consent = await adapter.find_consent(client_id, str(current_user))
            if consent is None:
                raise HTTPException(status_code=404, detail="Consent not found")
            await adapter.delete_consent(consent.id)

        return {"deleted": True}

    return router


async def _require_user(request: Request, get_current_user: Callable) -> Any:
    try:
        return await get_current_user(request)
    except Exception:
        raise HTTPException(status_code=401, detail="Not authenticated")


def _consent_response(consent) -> dict:
    return OAuthConsentResponse(
        id=consent.id,
        client_id=consent.client_id,
        user_id=consent.user_id,
        reference_id=consent.reference_id,
        scopes=consent.scopes or [],
        created_at=consent.created_at,
        updated_at=consent.updated_at,
    ).model_dump(mode="json")
