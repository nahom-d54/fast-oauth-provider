"""Well-known metadata endpoints (RFC8414, OIDC Discovery, JWKS)."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..config import OAuthOptions
from ..dependencies import get_base_url, get_issuer
from ..jwt_utils import public_pem_to_jwks


def make_metadata_router(
    options: OAuthOptions,
    public_key: str,
) -> APIRouter:
    router = APIRouter()

    def _build_metadata(base_url: str, issuer: str) -> dict:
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
            "id_token_signing_alg_values_supported": (
                ["RS256", "HS256"] if options.disable_jwt_plugin else ["RS256"]
            ),
            "code_challenge_methods_supported": ["S256"],
        }
        if options.allow_dynamic_client_registration:
            meta["registration_endpoint"] = f"{base_url}/oauth2/register"
        # Apply advertised_metadata overrides
        if options.advertised_metadata:
            meta.update(options.advertised_metadata.extra)
            # Also include extra fields defined directly on the model
            extra = options.advertised_metadata.model_extra or {}
            meta.update(extra)
        return meta

    @router.get("/.well-known/oauth-authorization-server")
    async def oauth_authorization_server(request: Request):
        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)
        return JSONResponse(_build_metadata(base_url, issuer))

    @router.get("/.well-known/openid-configuration")
    async def openid_configuration(request: Request):
        base_url = get_base_url(request)
        issuer = get_issuer(options, base_url)
        meta = _build_metadata(base_url, issuer)
        meta["claims_supported"] = [
            "sub",
            "name",
            "given_name",
            "family_name",
            "email",
            "email_verified",
            "picture",
            "locale",
        ]
        return JSONResponse(meta)

    jwks_path = options.jwks_path.lstrip("/")

    @router.get(f"/{jwks_path}")
    async def jwks(request: Request):
        return JSONResponse(public_pem_to_jwks(public_key))

    return router
