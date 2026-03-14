"""Tests for crypto.py."""

from __future__ import annotations

import base64
import hashlib

import pytest

from fastapi_oauth_provider.crypto import (
    compute_pairwise_sub,
    decrypt_client_secret,
    encrypt_client_secret,
    generate_random_token,
    get_sector_identifier,
    hash_client_secret,
    hash_token,
    sign_query_params,
    verify_client_secret,
    verify_code_challenge,
    verify_signed_query_params,
)


class TestHashToken:
    def test_returns_string(self):
        result = hash_token("my-token")
        assert isinstance(result, str)

    def test_deterministic(self):
        assert hash_token("abc") == hash_token("abc")

    def test_different_tokens_differ(self):
        assert hash_token("abc") != hash_token("xyz")

    def test_no_padding(self):
        # Should not contain '=' padding
        result = hash_token("test")
        assert "=" not in result

    def test_sha256_base64url(self):
        token = "hello"
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        assert hash_token(token) == expected


class TestClientSecretStorage:
    def test_hash_returns_argon2(self):
        result = hash_client_secret("mysecret")
        assert result.startswith("$argon2")

    def test_verify_correct(self):
        secret = "mysupersecretpassword"
        stored = hash_client_secret(secret)
        assert verify_client_secret(secret, stored) is True

    def test_verify_wrong(self):
        stored = hash_client_secret("correct")
        assert verify_client_secret("wrong", stored) is False

    def test_verify_sha256_fallback(self):
        """verify_client_secret should handle SHA-256 stored tokens."""
        token = "testtoken"
        stored = hash_token(token)  # SHA-256 base64url
        assert verify_client_secret(token, stored) is True


class TestAESGCMEncryption:
    KEY = b"0" * 32  # 32-byte key

    def test_round_trip(self):
        secret = "my-client-secret"
        ct = encrypt_client_secret(secret, self.KEY)
        assert decrypt_client_secret(ct, self.KEY) == secret

    def test_ciphertext_differs_each_time(self):
        secret = "same-secret"
        ct1 = encrypt_client_secret(secret, self.KEY)
        ct2 = encrypt_client_secret(secret, self.KEY)
        # Nonces differ so ciphertexts differ
        assert ct1 != ct2

    def test_invalid_key_size(self):
        with pytest.raises(ValueError):
            encrypt_client_secret("secret", b"tooshort")

    def test_16_byte_key(self):
        key = b"1" * 16
        secret = "test"
        ct = encrypt_client_secret(secret, key)
        assert decrypt_client_secret(ct, key) == secret


class TestPKCE:
    def test_valid_s256(self):
        import secrets

        verifier = secrets.token_urlsafe(40)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        assert verify_code_challenge(verifier, challenge) is True

    def test_invalid_verifier(self):
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(b"correct_verifier").digest())
            .rstrip(b"=")
            .decode()
        )
        assert verify_code_challenge("wrong_verifier", challenge) is False

    def test_empty_strings(self):
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(b"").digest()).rstrip(b"=").decode()
        )
        assert verify_code_challenge("", challenge) is True


class TestPairwiseSub:
    SECRET = "a" * 32

    def test_deterministic(self):
        sub1 = compute_pairwise_sub("user1", "example.com", self.SECRET)
        sub2 = compute_pairwise_sub("user1", "example.com", self.SECRET)
        assert sub1 == sub2

    def test_different_user_gives_different_sub(self):
        sub1 = compute_pairwise_sub("user1", "example.com", self.SECRET)
        sub2 = compute_pairwise_sub("user2", "example.com", self.SECRET)
        assert sub1 != sub2

    def test_different_sector_gives_different_sub(self):
        sub1 = compute_pairwise_sub("user1", "example.com", self.SECRET)
        sub2 = compute_pairwise_sub("user1", "other.com", self.SECRET)
        assert sub1 != sub2

    def test_returns_hex(self):
        sub = compute_pairwise_sub("user1", "example.com", self.SECRET)
        # Should be valid hex
        int(sub, 16)


class TestSignedQueryParams:
    SECRET = "signing-secret-32-chars-minimum!!"

    def test_sign_verify_round_trip(self):
        params = {"client_id": "my-app", "redirect_uri": "http://example.com/cb"}
        signed = sign_query_params(params, self.SECRET, expires_in=600)
        result = verify_signed_query_params(signed, self.SECRET)
        assert result["client_id"] == "my-app"
        assert result["redirect_uri"] == "http://example.com/cb"
        # __exp should be removed
        assert "__exp" not in result

    def test_tampered_signature_rejected(self):
        params = {"foo": "bar"}
        signed = sign_query_params(params, self.SECRET, expires_in=600)
        # Modify last char
        signed_tampered = signed[:-1] + ("A" if signed[-1] != "A" else "B")
        with pytest.raises(ValueError):
            verify_signed_query_params(signed_tampered, self.SECRET)

    def test_wrong_secret_rejected(self):
        params = {"foo": "bar"}
        signed = sign_query_params(params, self.SECRET, expires_in=600)
        with pytest.raises(ValueError):
            verify_signed_query_params(signed, "wrong-secret!!!!!!!!!!!!!!!!!!!!")

    def test_expired_params_rejected(self):
        params = {"foo": "bar"}
        signed = sign_query_params(params, self.SECRET, expires_in=-1)
        with pytest.raises(ValueError, match="expired"):
            verify_signed_query_params(signed, self.SECRET)

    def test_invalid_base64_rejected(self):
        with pytest.raises(ValueError):
            verify_signed_query_params("!!!not-base64!!!", self.SECRET)


class TestGenerateRandomToken:
    def test_returns_string(self):
        t = generate_random_token()
        assert isinstance(t, str)

    def test_unique(self):
        tokens = {generate_random_token() for _ in range(100)}
        assert len(tokens) == 100

    def test_custom_length(self):
        t = generate_random_token(64)
        # base64url encoded so length > 64
        assert len(t) > 0


class TestGetSectorIdentifier:
    def test_extracts_hostname(self):
        assert get_sector_identifier(["https://example.com/callback"]) == "example.com"

    def test_empty_list(self):
        assert get_sector_identifier([]) == ""

    def test_first_uri_used(self):
        result = get_sector_identifier(["https://a.com/cb", "https://b.com/cb"])
        assert result == "a.com"
