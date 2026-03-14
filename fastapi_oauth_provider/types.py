"""Pydantic request/response models for the OAuth 2.1 / OIDC provider."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# Shared primitives
# ---------------------------------------------------------------------------

GrantType = Literal["authorization_code", "client_credentials", "refresh_token"]
ResponseType = Literal["code", "token", "id_token"]
SubjectType = Literal["public", "pairwise"]
TokenEndpointAuthMethod = Literal[
    "client_secret_basic",
    "client_secret_post",
    "client_secret_jwt",
    "private_key_jwt",
    "none",
]


# ---------------------------------------------------------------------------
# Authorization Request
# ---------------------------------------------------------------------------


class AuthorizationRequest(BaseModel):
    response_type: str
    client_id: str
    redirect_uri: Optional[str] = None
    scope: Optional[str] = None
    state: Optional[str] = None
    nonce: Optional[str] = None
    prompt: Optional[str] = None
    max_age: Optional[int] = None
    acr_values: Optional[str] = None
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = None
    login_hint: Optional[str] = None
    id_token_hint: Optional[str] = None

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Token Request / Response
# ---------------------------------------------------------------------------


class TokenRequest(BaseModel):
    grant_type: GrantType
    # authorization_code
    code: Optional[str] = None
    redirect_uri: Optional[str] = None
    code_verifier: Optional[str] = None
    # client_credentials
    scope: Optional[str] = None
    # refresh_token
    refresh_token: Optional[str] = None
    # client auth (post method)
    client_id: Optional[str] = None
    client_secret: Optional[str] = None

    model_config = ConfigDict(extra="allow")


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: Optional[str] = None
    id_token: Optional[str] = None
    scope: Optional[str] = None


# ---------------------------------------------------------------------------
# Introspect
# ---------------------------------------------------------------------------


class IntrospectRequest(BaseModel):
    token: str
    token_type_hint: Optional[str] = None


class IntrospectResponse(BaseModel):
    active: bool
    scope: Optional[str] = None
    client_id: Optional[str] = None
    username: Optional[str] = None
    token_type: Optional[str] = None
    exp: Optional[int] = None
    iat: Optional[int] = None
    nbf: Optional[int] = None
    sub: Optional[str] = None
    aud: Optional[str | list[str]] = None
    iss: Optional[str] = None
    jti: Optional[str] = None

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Revoke
# ---------------------------------------------------------------------------


class RevokeRequest(BaseModel):
    token: str
    token_type_hint: Optional[str] = None


# ---------------------------------------------------------------------------
# UserInfo
# ---------------------------------------------------------------------------


class UserInfoResponse(BaseModel):
    sub: str
    name: Optional[str] = None
    given_name: Optional[str] = None
    family_name: Optional[str] = None
    email: Optional[str] = None
    email_verified: Optional[bool] = None
    picture: Optional[str] = None
    locale: Optional[str] = None
    updated_at: Optional[int] = None

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Consent
# ---------------------------------------------------------------------------


class ConsentRequest(BaseModel):
    accepted: bool
    # The signed query string that was originally passed to /consent page
    query: str
    scopes: Optional[list[str]] = None


# ---------------------------------------------------------------------------
# Client models
# ---------------------------------------------------------------------------


class OAuthClientBase(BaseModel):
    name: Optional[str] = None
    icon: Optional[str] = None
    uri: Optional[str] = None
    tos: Optional[str] = None
    policy: Optional[str] = None
    redirect_uris: list[str] = Field(default_factory=list)
    post_logout_redirect_uris: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    grant_types: list[str] = Field(default_factory=lambda: ["authorization_code"])
    response_types: list[str] = Field(default_factory=lambda: ["code"])
    token_endpoint_auth_method: TokenEndpointAuthMethod = "client_secret_basic"
    subject_type: SubjectType = "public"
    contacts: list[str] = Field(default_factory=list)
    software_id: Optional[str] = None
    software_version: Optional[str] = None


class OAuthClientCreate(OAuthClientBase):
    type: Optional[str] = None
    public: bool = False
    skip_consent: bool = False
    enable_end_session: bool = True
    require_pkce: bool = True
    user_id: Optional[str] = None
    reference_id: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None


class OAuthClientAdminCreate(OAuthClientCreate):
    """Full field set including server-only fields (admin only)."""

    disabled: bool = False
    client_id_issued_at: Optional[int] = None
    client_secret_expires_at: Optional[int] = None


class OAuthClientUpdate(BaseModel):
    name: Optional[str] = None
    icon: Optional[str] = None
    uri: Optional[str] = None
    tos: Optional[str] = None
    policy: Optional[str] = None
    redirect_uris: Optional[list[str]] = None
    post_logout_redirect_uris: Optional[list[str]] = None
    scopes: Optional[list[str]] = None
    grant_types: Optional[list[str]] = None
    response_types: Optional[list[str]] = None
    token_endpoint_auth_method: Optional[TokenEndpointAuthMethod] = None
    subject_type: Optional[SubjectType] = None
    contacts: Optional[list[str]] = None
    software_id: Optional[str] = None
    software_version: Optional[str] = None
    skip_consent: Optional[bool] = None
    enable_end_session: Optional[bool] = None
    require_pkce: Optional[bool] = None
    metadata: Optional[dict[str, Any]] = None


class OAuthClientAdminUpdate(OAuthClientUpdate):
    disabled: Optional[bool] = None
    type: Optional[str] = None
    public: Optional[bool] = None
    user_id: Optional[str] = None
    reference_id: Optional[str] = None


class OAuthClientResponse(BaseModel):
    id: str
    client_id: str
    name: Optional[str] = None
    icon: Optional[str] = None
    uri: Optional[str] = None
    tos: Optional[str] = None
    policy: Optional[str] = None
    redirect_uris: list[str]
    post_logout_redirect_uris: list[str]
    scopes: list[str]
    grant_types: list[str]
    response_types: list[str]
    token_endpoint_auth_method: str
    type: Optional[str] = None
    public: bool
    subject_type: str
    contacts: list[str]
    software_id: Optional[str] = None
    software_version: Optional[str] = None
    software_statement: Optional[str] = None
    skip_consent: bool
    enable_end_session: bool
    disabled: bool
    require_pkce: bool
    client_id_issued_at: Optional[int] = None
    client_secret_expires_at: Optional[int] = None
    user_id: Optional[str] = None
    reference_id: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class OAuthClientPublicResponse(BaseModel):
    """Public-facing client info (no secret, no internal fields)."""

    client_id: str
    name: Optional[str] = None
    icon: Optional[str] = None
    uri: Optional[str] = None
    tos: Optional[str] = None
    policy: Optional[str] = None


# ---------------------------------------------------------------------------
# Consent
# ---------------------------------------------------------------------------


class OAuthConsentResponse(BaseModel):
    id: str
    client_id: str
    user_id: str
    reference_id: Optional[str] = None
    scopes: list[str]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Dynamic Client Registration (RFC7591)
# ---------------------------------------------------------------------------


class DynamicRegistrationRequest(BaseModel):
    redirect_uris: list[str]
    response_types: Optional[list[str]] = None
    grant_types: Optional[list[str]] = None
    application_type: Optional[str] = None
    contacts: Optional[list[str]] = None
    client_name: Optional[str] = None
    logo_uri: Optional[str] = None
    client_uri: Optional[str] = None
    policy_uri: Optional[str] = None
    tos_uri: Optional[str] = None
    token_endpoint_auth_method: Optional[TokenEndpointAuthMethod] = None
    scope: Optional[str] = None
    software_id: Optional[str] = None
    software_version: Optional[str] = None
    software_statement: Optional[str] = None
    subject_type: Optional[SubjectType] = None

    model_config = ConfigDict(extra="allow")


class DynamicRegistrationResponse(BaseModel):
    client_id: str
    client_secret: Optional[str] = None
    client_id_issued_at: Optional[int] = None
    client_secret_expires_at: Optional[int] = None
    redirect_uris: list[str]
    grant_types: list[str]
    response_types: list[str]
    token_endpoint_auth_method: str
    registration_access_token: Optional[str] = None
    registration_client_uri: Optional[str] = None

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Server Metadata
# ---------------------------------------------------------------------------


class AuthServerMetadata(BaseModel):
    """RFC8414 Authorization Server Metadata."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    introspection_endpoint: Optional[str] = None
    revocation_endpoint: Optional[str] = None
    userinfo_endpoint: Optional[str] = None
    jwks_uri: Optional[str] = None
    registration_endpoint: Optional[str] = None
    end_session_endpoint: Optional[str] = None
    scopes_supported: Optional[list[str]] = None
    response_types_supported: list[str]
    grant_types_supported: Optional[list[str]] = None
    token_endpoint_auth_methods_supported: Optional[list[str]] = None
    subject_types_supported: Optional[list[str]] = None
    id_token_signing_alg_values_supported: Optional[list[str]] = None
    code_challenge_methods_supported: Optional[list[str]] = None

    model_config = ConfigDict(extra="allow")


class OIDCMetadata(AuthServerMetadata):
    """OpenID Connect Discovery Document."""

    userinfo_endpoint: Optional[str] = None
    subject_types_supported: Optional[list[str]] = None
    id_token_signing_alg_values_supported: Optional[list[str]] = None
    claims_supported: Optional[list[str]] = None


class ResourceServerMetadata(BaseModel):
    """RFC8707 Protected Resource Metadata."""

    resource: str
    authorization_servers: list[str]
    bearer_methods_supported: Optional[list[str]] = None
    scopes_supported: Optional[list[str]] = None

    model_config = ConfigDict(extra="allow")


# ---------------------------------------------------------------------------
# Internal: auth code payload stored in verification table
# ---------------------------------------------------------------------------


class VerificationValue(BaseModel):
    client_id: str
    redirect_uri: str
    scope: str
    code_challenge: Optional[str] = None
    code_challenge_method: Optional[str] = None
    nonce: Optional[str] = None
    auth_time: int
    user_id: str
    session_id: Optional[str] = None
    acr: Optional[str] = None
    expires_at: int


# ---------------------------------------------------------------------------
# Token info (used by introspect / revoke lookups)
# ---------------------------------------------------------------------------


class TokenInfo(BaseModel):
    token_type: str  # "access_token" | "refresh_token"
    client_id: str
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    scopes: list[str]
    expires_at: Optional[datetime] = None
    is_revoked: bool = False
    raw_token: Optional[str] = None
    reference_id: Optional[str] = None
    # JWT claims if applicable
    claims: Optional[dict[str, Any]] = None
