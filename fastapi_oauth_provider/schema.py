"""SQLAlchemy ORM models for the OAuth provider."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON


def _uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class OAuthClient(Base):
    __tablename__ = "oauth_clients"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    client_secret: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    icon: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    uri: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tos: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    policy: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    redirect_uris: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    post_logout_redirect_uris: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    grant_types: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    response_types: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    token_endpoint_auth_method: Mapped[str] = mapped_column(
        String(50), nullable=False, default="client_secret_basic"
    )
    type: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    subject_type: Mapped[str] = mapped_column(
        String(20), nullable=False, default="public"
    )
    contacts: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    software_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    software_version: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    software_statement: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    skip_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enable_end_session: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    disabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    require_pkce: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    client_id_issued_at: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    client_secret_expires_at: Mapped[Optional[int]] = mapped_column(
        Integer, nullable=True
    )
    user_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reference_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    metadata_: Mapped[Optional[dict[str, Any]]] = mapped_column(
        "metadata", JSON, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now(), onupdate=func.now()
    )


class OAuthRefreshToken(Base):
    __tablename__ = "oauth_refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    token: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    client_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    user_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    reference_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
    revoked: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    auth_time: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class OAuthAccessToken(Base):
    __tablename__ = "oauth_access_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    token: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    client_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    session_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    reference_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    refresh_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("oauth_refresh_tokens.id"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    refresh_token: Mapped[Optional[OAuthRefreshToken]] = relationship(
        "OAuthRefreshToken", foreign_keys=[refresh_id]
    )


class OAuthConsent(Base):
    __tablename__ = "oauth_consents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    client_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    user_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    reference_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now(), onupdate=func.now()
    )


class OAuthVerification(Base):
    """Auth codes stored as HMAC-keyed verifications."""

    __tablename__ = "oauth_verifications"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    key: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class OAuthKeyPair(Base):
    """Asymmetric key pair for JWT signing (persisted in DB)."""

    __tablename__ = "oauth_key_pairs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    algorithm: Mapped[str] = mapped_column(String(20), nullable=False)
    private_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=func.now()
    )
