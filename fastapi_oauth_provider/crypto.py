"""Cryptographic utilities: hashing, AES-GCM, PKCE, pairwise sub, HMAC signing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from argon2 import PasswordHasher as _PasswordHasher
from argon2.exceptions import VerifyMismatchError as _VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ph = _PasswordHasher()


# ---------------------------------------------------------------------------
# Token hashing
# ---------------------------------------------------------------------------


def hash_token(token: str) -> str:
    """SHA-256 hash of a token, base64url-encoded (no padding)."""
    digest = hashlib.sha256(token.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Client secret storage
# ---------------------------------------------------------------------------


def hash_client_secret(secret: str) -> str:
    """Argon2id hash of a client secret."""
    return _ph.hash(secret)


def verify_client_secret(raw: str, stored: str) -> bool:
    """Verify a raw client secret against a stored hash (argon2id or SHA-256 fallback)."""
    try:
        if stored.startswith("$argon2"):
            return _ph.verify(stored, raw)
        # Fallback: SHA-256 comparison
        return hmac.compare_digest(hash_token(raw), stored)
    except _VerifyMismatchError:
        return False
    except Exception:
        return False


def encrypt_client_secret(secret: str, key: bytes) -> str:
    """AES-GCM encrypt a client secret. Returns base64url(nonce + ciphertext)."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, secret.encode(), None)
    combined = nonce + ct
    return base64.urlsafe_b64encode(combined).decode()


def decrypt_client_secret(ciphertext: str, key: bytes) -> str:
    """AES-GCM decrypt a client secret."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    data = base64.urlsafe_b64decode(ciphertext + "==")
    nonce, ct = data[:12], data[12:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None).decode()


# ---------------------------------------------------------------------------
# PKCE
# ---------------------------------------------------------------------------


def verify_code_challenge(verifier: str, challenge: str) -> bool:
    """S256: base64url(sha256(verifier)) must equal challenge."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return hmac.compare_digest(computed, challenge)


# ---------------------------------------------------------------------------
# Pairwise subject identifier
# ---------------------------------------------------------------------------


def compute_pairwise_sub(user_id: str, sector: str, secret: str) -> str:
    """HMAC-SHA256(secret, sector + '.' + user_id), hex digest."""
    msg = f"{sector}.{user_id}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Signed query params (HMAC-SHA256 + expiry)
# ---------------------------------------------------------------------------


def sign_query_params(params: dict[str, Any], secret: str, expires_in: int) -> str:
    """
    Serialize *params* + expiry as a base64url-encoded HMAC-signed string.
    Returns a single opaque string suitable for embedding in a redirect URL.
    """
    payload = dict(params)
    payload["__exp"] = int(time.time()) + expires_in
    serialized = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    sig = hmac.new(secret.encode(), serialized.encode(), hashlib.sha256).hexdigest()
    bundle = json.dumps({"p": serialized, "s": sig}, separators=(",", ":"))
    return base64.urlsafe_b64encode(bundle.encode()).decode()


def verify_signed_query_params(signed: str, secret: str) -> dict[str, Any]:
    """
    Verify a signed query string produced by :func:`sign_query_params`.
    Returns the original params dict (without ``__exp``).
    Raises ``ValueError`` on tampering or expiry.
    """
    try:
        bundle = json.loads(base64.urlsafe_b64decode(signed + "==").decode())
        serialized: str = bundle["p"]
        expected_sig: str = bundle["s"]
    except Exception as exc:
        raise ValueError("Invalid signed params") from exc

    # Constant-time signature check
    actual_sig = hmac.new(
        secret.encode(), serialized.encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(actual_sig, expected_sig):
        raise ValueError("Signature mismatch")

    payload: dict[str, Any] = json.loads(serialized)
    exp = payload.pop("__exp", 0)
    if int(time.time()) > exp:
        raise ValueError("Signed params expired")
    return payload


# ---------------------------------------------------------------------------
# Random token generation
# ---------------------------------------------------------------------------


def generate_random_token(length: int = 32) -> str:
    """Generate a URL-safe random token of *length* bytes (base64url-encoded)."""
    return secrets.token_urlsafe(length)


# ---------------------------------------------------------------------------
# Sector identifier
# ---------------------------------------------------------------------------


def get_sector_identifier(redirect_uris: list[str]) -> str:
    """Return the hostname of the first redirect URI (sector identifier)."""
    if not redirect_uris:
        return ""
    parsed = urlparse(redirect_uris[0])
    return parsed.hostname or ""
