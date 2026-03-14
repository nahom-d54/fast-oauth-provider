"""Token issuance, storage, lookup, and rotation."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from jose import JWTError

from .crypto import generate_random_token, hash_token
from .database import StorageAdapter
from .jwt_utils import create_jwt, verify_jwt
from .types import TokenInfo, VerificationValue

# ---------------------------------------------------------------------------
# Authorization codes
# ---------------------------------------------------------------------------


async def store_auth_code(
    adapter: StorageAdapter,
    code: str,
    value: VerificationValue,
    expires_in: int,
) -> None:
    key = hash_token(code)
    await adapter.store_verification(key, value.model_dump(), expires_in)


async def consume_auth_code(
    adapter: StorageAdapter, code: str
) -> Optional[VerificationValue]:
    key = hash_token(code)
    data = await adapter.get_verification(key)
    if data is None:
        return None
    await adapter.delete_verification(key)
    return VerificationValue(**data)


# ---------------------------------------------------------------------------
# Access tokens
# ---------------------------------------------------------------------------


async def issue_jwt_access_token(
    claims: dict[str, Any],
    private_key: str,
    alg: str,
    expires_in: int,
) -> str:
    now = int(time.time())
    payload = {
        "iat": now,
        "exp": now + expires_in,
        **claims,
    }
    return create_jwt(payload, private_key, algorithm=alg)


async def issue_opaque_access_token(
    adapter: StorageAdapter,
    data: dict[str, Any],
    expires_in: int,
    generator: Optional[Callable] = None,
    prefix: str = "",
) -> str:
    if generator:
        raw = await generator()
    else:
        raw = generate_random_token(32)
    token = f"{prefix}{raw}" if prefix else raw
    token_hash = hash_token(token)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
    await adapter.store_access_token(
        {
            **data,
            "token": token_hash,
            "expires_at": expires_at,
        }
    )
    return token


# ---------------------------------------------------------------------------
# Refresh tokens
# ---------------------------------------------------------------------------


async def issue_refresh_token(
    adapter: StorageAdapter,
    data: dict[str, Any],
    expires_in: int,
    format_hook=None,
    prefix: str = "",
) -> str:
    raw = generate_random_token(32)
    token = f"{prefix}{raw}" if prefix else raw
    stored = token
    if format_hook and hasattr(format_hook, "encrypt"):
        stored = await format_hook.encrypt(token)
    token_hash = hash_token(stored)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
    await adapter.store_refresh_token(
        {
            **data,
            "token": token_hash,
            "expires_at": expires_at,
        }
    )
    return token


async def rotate_refresh_token(
    adapter: StorageAdapter,
    old_token: str,
    new_data: dict[str, Any],
    expires_in: int,
    format_hook=None,
    prefix: str = "",
) -> str:
    old_hash = hash_token(old_token)
    existing = await adapter.find_refresh_token(old_hash)
    if existing is None:
        raise ValueError("Refresh token not found")

    if existing.revoked is not None:
        # REPLAY ATTACK — wipe all tokens for this user+client
        await adapter.delete_all_tokens_for_user_client(
            existing.user_id, existing.client_id
        )
        raise ValueError("Replay attack detected: refresh token already revoked")

    # Mark old token revoked
    now = datetime.now(timezone.utc)
    await adapter.revoke_refresh_token(old_hash, now)

    # Issue new refresh token
    return await issue_refresh_token(
        adapter, new_data, expires_in, format_hook=format_hook, prefix=prefix
    )


# ---------------------------------------------------------------------------
# ID tokens
# ---------------------------------------------------------------------------


async def issue_id_token(
    claims: dict[str, Any],
    key: str,
    alg: str,
    expires_in: int,
) -> str:
    now = int(time.time())
    payload = {
        "iat": now,
        "exp": now + expires_in,
        **claims,
    }
    if alg == "HS256":
        from .jwt_utils import create_hs256_jwt

        return create_hs256_jwt(payload, key)
    return create_jwt(payload, key, algorithm=alg)


# ---------------------------------------------------------------------------
# Token lookup (for introspect / revoke)
# ---------------------------------------------------------------------------


async def lookup_token(
    adapter: StorageAdapter,
    token: str,
    token_type_hint: Optional[str] = None,
    public_key: Optional[str] = None,
    algorithms: Optional[list[str]] = None,
) -> Optional[TokenInfo]:
    """
    Try to resolve a token to TokenInfo.
    Order:
    1. JWT decode (if public_key provided)
    2. Opaque access token hash lookup
    3. Refresh token hash lookup
    """
    # 1. Try JWT
    if public_key and token_type_hint != "refresh_token":
        try:
            claims = verify_jwt(token, public_key, algorithms=algorithms or ["RS256"])
            scopes = claims.get("scope", "").split() if claims.get("scope") else []
            exp_ts = claims.get("exp")
            exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else None
            # Check JWT revocation blocklist
            jwt_hash = hash_token(token)
            revocation_marker = await adapter.get_verification(
                f"jwt_revoked:{jwt_hash}"
            )
            is_revoked = revocation_marker is not None
            return TokenInfo(
                token_type="access_token",
                client_id=claims.get("azp") or claims.get("client_id", ""),
                user_id=claims.get("sub"),
                session_id=claims.get("sid"),
                scopes=scopes,
                expires_at=exp_dt,
                is_revoked=is_revoked,
                raw_token=token,
                claims=claims,
            )
        except JWTError:
            pass

    # 2. Try opaque access token
    if token_type_hint in (None, "access_token"):
        token_hash = hash_token(token)
        row = await adapter.find_access_token(token_hash)
        if row:
            return TokenInfo(
                token_type="access_token",
                client_id=row.client_id,
                user_id=row.user_id,
                session_id=row.session_id,
                scopes=row.scopes,
                expires_at=(
                    row.expires_at.replace(tzinfo=timezone.utc)
                    if row.expires_at
                    else None
                ),
                is_revoked=False,
                raw_token=token,
                reference_id=row.reference_id,
            )

    # 3. Try refresh token
    token_hash = hash_token(token)
    row = await adapter.find_refresh_token(token_hash)
    if row:
        return TokenInfo(
            token_type="refresh_token",
            client_id=row.client_id,
            user_id=row.user_id,
            session_id=row.session_id,
            scopes=row.scopes,
            expires_at=(
                row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at else None
            ),
            is_revoked=row.revoked is not None,
            raw_token=token,
            reference_id=row.reference_id,
        )

    return None
