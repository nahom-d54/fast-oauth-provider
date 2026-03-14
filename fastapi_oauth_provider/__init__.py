"""Public API for fastapi-oauth-provider."""

from .config import (
    AdvertisedMetadata,
    ClientSecretFormat,
    FlowHook,
    OAuthClientConfig,
    OAuthOptions,
    RateLimitConfig,
    RefreshTokenFormat,
    TokenPrefixConfig,
)
from .database import (
    SQLAlchemyAdapter,
    StorageAdapter,
    create_all_tables,
    make_sqlite_adapter,
)
from .provider import oauth_provider

__all__ = [
    "oauth_provider",
    "OAuthOptions",
    "StorageAdapter",
    "SQLAlchemyAdapter",
    "create_all_tables",
    "make_sqlite_adapter",
    "TokenPrefixConfig",
    "RateLimitConfig",
    "FlowHook",
    "RefreshTokenFormat",
    "ClientSecretFormat",
    "AdvertisedMetadata",
    "OAuthClientConfig",
]
