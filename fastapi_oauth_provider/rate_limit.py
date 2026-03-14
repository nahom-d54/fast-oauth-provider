"""Rate limit factory using slowapi."""

from __future__ import annotations

from typing import Optional

from fastapi import Request
from slowapi import Limiter
from slowapi.util import get_remote_address

from .config import RateLimitConfig


def _default_key_func(request: Request) -> str:
    return get_remote_address(request) or "unknown"


def make_limiter(config: Optional[RateLimitConfig] = None) -> Limiter:
    key_func = (
        config.key_func if config and config.key_func else None
    ) or _default_key_func
    return Limiter(key_func=key_func)


# Default limits (used if no config provided)
DEFAULT_LIMITS = RateLimitConfig()


def get_limit(config: Optional[RateLimitConfig], endpoint: str) -> str:
    """Return the rate limit string for the given endpoint name."""
    cfg = config or DEFAULT_LIMITS
    mapping = {
        "token": cfg.token,
        "authorize": cfg.authorize,
        "introspect": cfg.introspect,
        "revoke": cfg.revoke,
        "register": cfg.register_client,
        "userinfo": cfg.userinfo,
    }
    return mapping.get(endpoint, "60/minute")
