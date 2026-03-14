"""JWT utilities: key management, JWT creation, JWKS endpoint."""

from __future__ import annotations

import json
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwt
from jwcrypto import jwk

from .database import StorageAdapter

# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------


def generate_rsa_key_pair() -> tuple[str, str]:
    """Generate RSA-2048 key pair. Returns (private_pem, public_pem)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = (
        private_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return private_pem, public_pem


# ---------------------------------------------------------------------------
# Key loading (ensure keys available, auto-generate if needed)
# ---------------------------------------------------------------------------


async def ensure_key_pair(
    adapter: StorageAdapter,
    algorithm: str = "RS256",
    private_key_pem: Optional[str] = None,
    public_key_pem: Optional[str] = None,
) -> tuple[str, str]:
    """
    Return (private_pem, public_pem). Priority:
    1. Explicitly passed PEM strings.
    2. DB-persisted key pair.
    3. Auto-generate and persist.
    """
    if private_key_pem and public_key_pem:
        return private_key_pem, public_key_pem

    row = await adapter.get_key_pair(algorithm)
    if row:
        return row.private_key_pem, row.public_key_pem

    private_pem, public_pem = generate_rsa_key_pair()
    await adapter.store_key_pair(algorithm, private_pem, public_pem)
    return private_pem, public_pem


# ---------------------------------------------------------------------------
# JWT creation
# ---------------------------------------------------------------------------


def create_jwt(
    claims: dict[str, Any],
    private_key_pem: str,
    algorithm: str = "RS256",
) -> str:
    """Sign *claims* with the given private key."""
    return jwt.encode(claims, private_key_pem, algorithm=algorithm)


# ---------------------------------------------------------------------------
# JWT verification
# ---------------------------------------------------------------------------


def verify_jwt(
    token: str,
    public_key_pem: str,
    algorithms: list[str] | None = None,
    audience: str | None = None,
    issuer: str | None = None,
) -> dict[str, Any]:
    """
    Verify *token* and return decoded claims.
    Raises ``JWTError`` on failure.
    """
    opts: dict[str, Any] = {}
    if audience is None:
        opts["verify_aud"] = False
    return jwt.decode(
        token,
        public_key_pem,
        algorithms=algorithms or ["RS256", "HS256"],
        audience=audience,
        issuer=issuer,
        options=opts,
    )


# ---------------------------------------------------------------------------
# JWKS generation
# ---------------------------------------------------------------------------


def public_pem_to_jwks(public_key_pem: str, kid: str = "1") -> dict[str, Any]:
    """Convert a PEM public key to a JWKS dict."""
    key = jwk.JWK.from_pem(public_key_pem.encode())
    jwks_dict = json.loads(key.export_public())
    jwks_dict["use"] = "sig"
    jwks_dict["kid"] = kid
    return {"keys": [jwks_dict]}


# ---------------------------------------------------------------------------
# HS256 (disable_jwt_plugin mode)
# ---------------------------------------------------------------------------


def create_hs256_jwt(claims: dict[str, Any], secret: str) -> str:
    return jwt.encode(claims, secret, algorithm="HS256")


def verify_hs256_jwt(token: str, secret: str) -> dict[str, Any]:
    return jwt.decode(
        token, secret, algorithms=["HS256"], options={"verify_aud": False}
    )
