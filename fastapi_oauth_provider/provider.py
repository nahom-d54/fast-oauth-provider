"""Main factory: oauth_provider() → APIRouter."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Callable

from fastapi import APIRouter, FastAPI, Request

from .config import OAuthOptions
from .database import StorageAdapter
from .endpoints.authorize import make_authorize_router
from .endpoints.consent import make_consent_router
from .endpoints.continue_ import make_continue_router
from .endpoints.metadata import make_metadata_router
from .endpoints.register import make_register_router
from .jwt_utils import ensure_key_pair
from .management.clients import make_client_management_router
from .management.consents import make_consent_management_router


async def _init_keys(options: OAuthOptions, adapter: StorageAdapter) -> tuple[str, str]:
    return await ensure_key_pair(
        adapter,
        algorithm="RS256",
        private_key_pem=options.private_key,
        public_key_pem=options.public_key,
    )


def oauth_provider(
    options: OAuthOptions,
    adapter: StorageAdapter,
    get_current_user: Callable,
    get_current_session: Callable,
    private_key: str | None = None,
    public_key: str | None = None,
) -> APIRouter:
    """
    Returns a fully-configured FastAPI APIRouter containing all OAuth 2.1 / OIDC
    endpoints, rate limiting, and lifecycle management.

    If *private_key* / *public_key* are not provided, they are taken from
    ``options.private_key`` / ``options.public_key``.  If those are also absent,
    a new RSA-2048 key pair is generated and persisted via the adapter on first
    startup (requires the DB to be available at mount time via the on_startup hook
    returned in the router's lifespan, or call ``await init_oauth_provider`` before
    serving requests).

    Mount with: ``app.include_router(router)``
    """
    # Allow key injection via direct params (overrides options)
    if private_key:
        options = options.model_copy(
            update={
                "private_key": private_key,
                "public_key": public_key or options.public_key,
            }
        )

    # We use a mutable container so the sub-routers can refer to the keys
    # once they are resolved during startup.
    # ---------------------------------------------------------------
    # Startup: resolve/generate key pair
    # ---------------------------------------------------------------
    @asynccontextmanager
    async def _startup(app: FastAPI):
        priv, pub = await _init_keys(options, adapter)
        _keys["private"] = priv
        _keys["public"] = pub
        yield
        _keys.clear()

    _keys: dict = {}

    router = APIRouter(lifespan=_startup)

    # ---------------------------------------------------------------
    # Include sub-routers
    # Note: key-dependent routers are included with closures that read
    # _keys at request time, so startup order is correct.
    # ---------------------------------------------------------------

    # Metadata (needs public key at request time)
    router.include_router(_make_lazy_metadata_router(options, _keys))

    # Authorize
    router.include_router(
        make_authorize_router(options, adapter, get_current_user, get_current_session)
    )

    # Token
    router.include_router(
        _make_lazy_token_router(
            options, adapter, get_current_user, get_current_session, _keys
        )
    )

    # Introspect
    router.include_router(_make_lazy_introspect_router(options, adapter, _keys))

    # Revoke
    router.include_router(_make_lazy_revoke_router(options, adapter, _keys))

    # UserInfo
    router.include_router(
        _make_lazy_userinfo_router(options, adapter, get_current_user, _keys)
    )

    # Consent
    router.include_router(
        make_consent_router(options, adapter, get_current_user, get_current_session)
    )

    # Continue
    router.include_router(
        make_continue_router(options, adapter, get_current_user, get_current_session)
    )

    # Logout
    router.include_router(
        _make_lazy_logout_router(
            options, adapter, get_current_user, get_current_session, _keys
        )
    )

    # Dynamic Registration
    router.include_router(make_register_router(options, adapter, get_current_user))

    # Client Management
    router.include_router(
        make_client_management_router(options, adapter, get_current_user)
    )

    # Consent Management
    router.include_router(
        make_consent_management_router(options, adapter, get_current_user)
    )

    return router


# ---------------------------------------------------------------------------
# Lazy router wrappers (read keys from _keys dict at request time)
# ---------------------------------------------------------------------------


def _make_lazy_metadata_router(options: OAuthOptions, _keys: dict) -> APIRouter:
    r = APIRouter()

    @r.get("/.well-known/oauth-authorization-server")
    async def _oauth_as(request: Request):
        from .dependencies import get_base_url, get_issuer

        pub = _keys.get("public", "")
        inner = make_metadata_router(options, pub)
        # Re-route to inner endpoint
        from fastapi.responses import JSONResponse

        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)

        meta: dict = {
            "issuer": issuer,
            "authorization_endpoint": f"{base_url}/oauth2/authorize",
            "token_endpoint": f"{base_url}/oauth2/token",
            "introspection_endpoint": f"{base_url}/oauth2/introspect",
            "revocation_endpoint": f"{base_url}/oauth2/revoke",
            "userinfo_endpoint": f"{base_url}/oauth2/userinfo",
            "jwks_uri": f"{base_url}{options.jwks_path}",
            "end_session_endpoint": f"{base_url}/oauth2/end-session",
            "scopes_supported": options.scopes,
            "response_types_supported": ["code"],
            "grant_types_supported": options.grant_types,
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
            ],
            "subject_types_supported": ["public", "pairwise"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
        }
        if options.allow_dynamic_client_registration:
            meta["registration_endpoint"] = f"{base_url}/oauth2/register"
        if options.advertised_metadata:
            meta.update(options.advertised_metadata.extra)
        return JSONResponse(meta)

    @r.get("/.well-known/openid-configuration")
    async def _oidc(request: Request):
        from fastapi.responses import JSONResponse

        from .dependencies import get_base_url, get_issuer

        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)
        meta: dict = {
            "issuer": issuer,
            "authorization_endpoint": f"{base_url}/oauth2/authorize",
            "token_endpoint": f"{base_url}/oauth2/token",
            "introspection_endpoint": f"{base_url}/oauth2/introspect",
            "revocation_endpoint": f"{base_url}/oauth2/revoke",
            "userinfo_endpoint": f"{base_url}/oauth2/userinfo",
            "jwks_uri": f"{base_url}{options.jwks_path}",
            "end_session_endpoint": f"{base_url}/oauth2/end-session",
            "scopes_supported": options.scopes,
            "response_types_supported": ["code"],
            "grant_types_supported": options.grant_types,
            "token_endpoint_auth_methods_supported": [
                "client_secret_basic",
                "client_secret_post",
            ],
            "subject_types_supported": ["public", "pairwise"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": [
                "sub",
                "name",
                "given_name",
                "family_name",
                "email",
                "email_verified",
            ],
        }
        if options.allow_dynamic_client_registration:
            meta["registration_endpoint"] = f"{base_url}/oauth2/register"
        if options.advertised_metadata:
            meta.update(options.advertised_metadata.extra)
        return JSONResponse(meta)

    jwks_path = options.jwks_path.lstrip("/")

    @r.get(f"/{jwks_path}")
    async def _jwks(request: Request):
        from fastapi.responses import JSONResponse

        from .jwt_utils import public_pem_to_jwks

        pub = _keys.get("public", "")
        return JSONResponse(public_pem_to_jwks(pub))

    return r


def _make_lazy_token_router(
    options, adapter, get_current_user, get_current_session, _keys
):
    from fastapi import HTTPException

    from .endpoints.token import (
        _handle_authorization_code,
        _handle_client_credentials,
        _handle_refresh_token,
    )

    r = APIRouter()

    @r.post("/oauth2/token")
    async def _token(request: Request):
        from .dependencies import get_base_url, get_issuer

        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)
        private_key = _keys.get("private", "")
        public_key = _keys.get("public", "")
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
                status_code=400, detail=f"Unsupported grant_type: {grant_type}"
            )

    return r


def _make_lazy_introspect_router(options, adapter, _keys):
    import time
    from datetime import timezone

    from fastapi import HTTPException
    from fastapi.responses import JSONResponse

    from .tokens import lookup_token

    r = APIRouter()

    @r.post("/oauth2/introspect")
    async def _introspect(request: Request):
        from .dependencies import authenticate_client

        await authenticate_client(request, adapter, options)
        form = await request.form()
        token = str(form.get("token") or "")
        token_type_hint_raw = form.get("token_type_hint")
        token_type_hint: str | None = (
            str(token_type_hint_raw) if token_type_hint_raw else None
        )
        if not token:
            raise HTTPException(status_code=400, detail="Missing token")
        public_key = _keys.get("public")
        info = await lookup_token(
            adapter,
            token,
            token_type_hint=token_type_hint,
            public_key=public_key if not options.disable_jwt_plugin else None,
            algorithms=["RS256"],
        )
        if info is None or info.is_revoked:
            return JSONResponse({"active": False})
        if info.expires_at:
            exp_ts = info.expires_at.replace(tzinfo=timezone.utc).timestamp()
            if exp_ts < time.time():
                return JSONResponse({"active": False})
        resp: dict = {
            "active": True,
            "client_id": info.client_id,
            "token_type": info.token_type,
            "scope": " ".join(info.scopes),
        }
        if info.user_id:
            resp["sub"] = info.user_id
        if info.expires_at:
            resp["exp"] = int(info.expires_at.timestamp())
        if info.session_id:
            resp["sid"] = info.session_id
        if info.claims:
            resp.update({k: v for k, v in info.claims.items() if k not in resp})
        return JSONResponse(resp)

    return r


def _make_lazy_revoke_router(options, adapter, _keys):
    from fastapi import HTTPException
    from fastapi.responses import JSONResponse

    from .crypto import hash_token
    from .tokens import lookup_token

    r = APIRouter()

    @r.post("/oauth2/revoke")
    async def _revoke(request: Request):
        from .dependencies import authenticate_client

        await authenticate_client(request, adapter, options)
        form = await request.form()
        token = str(form.get("token") or "")
        token_type_hint_raw = form.get("token_type_hint")
        token_type_hint: str | None = (
            str(token_type_hint_raw) if token_type_hint_raw else None
        )
        if not token:
            raise HTTPException(status_code=400, detail="Missing token")
        public_key = _keys.get("public")
        info = await lookup_token(
            adapter,
            token,
            token_type_hint=token_type_hint,
            public_key=public_key if not options.disable_jwt_plugin else None,
            algorithms=["RS256"],
        )
        if info is None:
            return JSONResponse({})
        tok_hash = hash_token(token)
        if info.token_type == "access_token":
            await adapter.revoke_access_token(tok_hash)
            # JWT access tokens are stateless — store a revocation marker
            # in the verification table so lookup_token can detect revocation.
            if info.claims:
                import time as _time

                exp_ts = info.claims.get("exp")
                ttl = max(int(exp_ts - _time.time()), 1) if exp_ts else 86400
                await adapter.store_verification(
                    f"jwt_revoked:{tok_hash}",
                    {"revoked": True},
                    ttl,
                )
        elif info.token_type == "refresh_token":
            from datetime import datetime, timezone

            await adapter.revoke_refresh_token(tok_hash, datetime.now(timezone.utc))
        return JSONResponse({})

    return r


def _make_lazy_userinfo_router(options, adapter, get_current_user, _keys):
    import time
    from datetime import timezone

    from fastapi import HTTPException
    from fastapi.responses import JSONResponse

    from .crypto import compute_pairwise_sub, get_sector_identifier
    from .tokens import lookup_token

    r = APIRouter()

    @r.get("/oauth2/userinfo")
    @r.post("/oauth2/userinfo")
    async def _userinfo(request: Request):
        auth = request.headers.get("authorization", "")
        token = None
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
        if not token:
            raise HTTPException(
                status_code=401,
                detail="Missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        public_key = _keys.get("public")
        info = await lookup_token(
            adapter,
            token,
            token_type_hint="access_token",
            public_key=public_key if not options.disable_jwt_plugin else None,
            algorithms=["RS256"],
        )
        if info is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if info.expires_at:
            exp = info.expires_at.replace(tzinfo=timezone.utc).timestamp()
            if exp < time.time():
                raise HTTPException(
                    status_code=401,
                    detail="Token expired",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        user_id = info.user_id
        if not user_id:
            raise HTTPException(status_code=400, detail="Token has no user subject")
        sub = user_id
        client = await adapter.find_client(info.client_id)
        if (
            client
            and getattr(client, "subject_type", "public") == "pairwise"
            and options.pairwise_secret
        ):
            redirect_uris = getattr(client, "redirect_uris", []) or []
            sector = get_sector_identifier(redirect_uris)
            sub = compute_pairwise_sub(user_id, sector, options.pairwise_secret)
        claims: dict = {"sub": sub}
        if info.claims:
            for k in (
                "name",
                "given_name",
                "family_name",
                "email",
                "email_verified",
                "picture",
                "locale",
                "updated_at",
            ):
                if k in info.claims:
                    claims[k] = info.claims[k]
        if options.custom_userinfo_claims:
            extra = await options.custom_userinfo_claims(
                user_id, info.scopes, info.client_id
            )
            if extra:
                claims.update(extra)
        return JSONResponse(claims)

    return r


def _make_lazy_logout_router(
    options, adapter, get_current_user, get_current_session, _keys
):
    from fastapi import HTTPException
    from fastapi.responses import RedirectResponse

    r = APIRouter()

    @r.get("/oauth2/end-session")
    async def _logout(
        request: Request,
        id_token_hint=None,
        post_logout_redirect_uri=None,
        state=None,
        client_id=None,
    ):
        public_key = _keys.get("public", "")
        from .jwt_utils import verify_jwt

        if id_token_hint and public_key:
            try:
                verify_jwt(id_token_hint, public_key, algorithms=["RS256"])
            except Exception:
                pass
        if post_logout_redirect_uri and client_id:
            client = await adapter.find_client(client_id)
            if client:
                allowed = getattr(client, "post_logout_redirect_uris", []) or []
                if post_logout_redirect_uri not in allowed:
                    raise HTTPException(
                        status_code=400, detail="Invalid post_logout_redirect_uri"
                    )
        if post_logout_redirect_uri:
            from urllib.parse import urlencode

            params: dict = {}
            if state:
                params["state"] = state
            url = post_logout_redirect_uri
            if params:
                url += f"?{urlencode(params)}"
            return RedirectResponse(url)
        base_url = str(request.base_url).rstrip("/")
        return RedirectResponse(base_url)

    return r
