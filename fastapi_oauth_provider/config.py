"""OAuthOptions configuration model."""

from __future__ import annotations

from typing import Any, Callable, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class TokenPrefixConfig(BaseModel):
    access_token: str = ""
    refresh_token: str = ""
    client_secret: str = ""


class RateLimitConfig(BaseModel):
    token: str = "20/minute"
    authorize: str = "30/minute"
    introspect: str = "100/minute"
    revoke: str = "30/minute"
    register_client: str = "5/minute"
    userinfo: str = "60/minute"
    key_func: Optional[Callable] = None

    model_config = {"arbitrary_types_allowed": True}


class FlowHook(BaseModel):
    should_redirect: Callable  # async (request) -> bool | str (redirect URL)

    model_config = {"arbitrary_types_allowed": True}


class RefreshTokenFormat(BaseModel):
    """Custom encrypt/decrypt hooks for refresh tokens."""

    encrypt: Callable  # async (raw_token: str) -> str
    decrypt: Callable  # async (stored: str) -> str

    model_config = {"arbitrary_types_allowed": True}


class ClientSecretFormat(BaseModel):
    """Custom store/verify hooks for client secrets."""

    store: Callable  # async (raw_secret: str) -> str
    verify: Callable  # async (raw_secret: str, stored: str) -> bool

    model_config = {"arbitrary_types_allowed": True}


class AdvertisedMetadata(BaseModel):
    """Overrides for well-known metadata endpoints."""

    extra: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}


class OAuthClientConfig(BaseModel):
    """Trusted client config (in-memory, TTL-cached)."""

    client_id: str
    client_secret: Optional[str] = None
    redirect_uris: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=list)
    grant_types: list[str] = Field(default_factory=lambda: ["authorization_code"])
    public: bool = False
    skip_consent: bool = False
    require_pkce: bool = True

    model_config = {"extra": "allow"}


class OAuthOptions(BaseModel):
    # Required
    login_page: str
    consent_page: str

    # Scopes
    scopes: list[str] = ["openid", "profile", "email", "offline_access"]

    # Token lifetimes (seconds)
    access_token_expires_in: int = 3600
    refresh_token_expires_in: int = 2592000
    id_token_expires_in: int = 36000
    code_expires_in: int = 600
    m2m_access_token_expires_in: int = 3600
    scope_expirations: dict[str, int] = Field(default_factory=dict)

    # Token storage
    store_tokens: Literal["hashed"] | Any = "hashed"
    format_refresh_token: Optional[RefreshTokenFormat] = None

    # Client secret storage
    store_client_secret: Literal["hashed", "encrypted"] | Any = "hashed"

    # Dynamic registration
    allow_dynamic_client_registration: bool = False
    allow_unauthenticated_client_registration: bool = False
    client_registration_default_scopes: Optional[list[str]] = None
    client_registration_allowed_scopes: Optional[list[str]] = None
    client_registration_client_secret_expiration: Optional[int] = None

    # JWT mode
    disable_jwt_plugin: bool = False

    # Pairwise subjects
    pairwise_secret: Optional[str] = None

    # Custom claims hooks
    custom_userinfo_claims: Optional[Callable] = None
    custom_id_token_claims: Optional[Callable] = None
    custom_access_token_claims: Optional[Callable] = None

    # RBAC hook
    client_privileges: Optional[Callable] = None

    # Client reference hook
    client_reference: Optional[Callable] = None

    # Custom generators
    generate_client_id: Optional[Callable] = None
    generate_client_secret: Optional[Callable] = None
    generate_opaque_access_token: Optional[Callable] = None
    generate_refresh_token: Optional[Callable] = None

    # Token/secret prefixes
    prefix: TokenPrefixConfig = Field(default_factory=TokenPrefixConfig)

    # Issuer override
    issuer: Optional[str] = None

    # Trusted clients
    cached_trusted_clients: Optional[dict[str, OAuthClientConfig]] = None

    # Valid token audiences
    valid_audiences: Optional[list[str]] = None

    # Well-known metadata overrides
    advertised_metadata: Optional[AdvertisedMetadata] = None

    # Rate limit config
    rate_limit: Optional[RateLimitConfig] = None

    # Silence warnings
    silence_warnings: bool = False

    # Grant types allowed globally
    grant_types: list[str] = [
        "authorization_code",
        "client_credentials",
        "refresh_token",
    ]

    # Flow redirect hooks
    signup: Optional[FlowHook] = None
    select_account: Optional[FlowHook] = None
    post_login: Optional[FlowHook] = None

    # Asymmetric key pair (PEM strings)
    private_key: Optional[str] = None
    public_key: Optional[str] = None
    jwks_path: str = "/jwks"

    # AES encryption key for client secrets (32 bytes hex or raw)
    encryption_key: Optional[bytes] = None

    model_config = {"arbitrary_types_allowed": True}

    @field_validator("pairwise_secret")
    @classmethod
    def validate_pairwise_secret(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and len(v) < 32:
            raise ValueError("pairwise_secret must be at least 32 characters")
        return v
