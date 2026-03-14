"""Storage adapter ABC and SQLAlchemy implementation."""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .schema import (
    Base,
    OAuthAccessToken,
    OAuthClient,
    OAuthConsent,
    OAuthKeyPair,
    OAuthRefreshToken,
    OAuthVerification,
)

# ---------------------------------------------------------------------------
# Row type aliases
# ---------------------------------------------------------------------------

OAuthClientRow = OAuthClient
OAuthAccessTokenRow = OAuthAccessToken
OAuthRefreshTokenRow = OAuthRefreshToken
OAuthConsentRow = OAuthConsent
OAuthVerificationRow = OAuthVerification
OAuthKeyPairRow = OAuthKeyPair


# ---------------------------------------------------------------------------
# Abstract Storage Adapter
# ---------------------------------------------------------------------------


class StorageAdapter(ABC):
    # ------------------------------------------------------------------
    # Clients
    # ------------------------------------------------------------------

    @abstractmethod
    async def find_client(self, client_id: str) -> Optional[OAuthClientRow]: ...

    @abstractmethod
    async def create_client(self, data: dict[str, Any]) -> OAuthClientRow: ...

    @abstractmethod
    async def update_client(
        self, client_id: str, data: dict[str, Any]
    ) -> OAuthClientRow: ...

    @abstractmethod
    async def delete_client(self, client_id: str) -> None: ...

    @abstractmethod
    async def find_many_clients(
        self, where: dict[str, Any]
    ) -> list[OAuthClientRow]: ...

    # ------------------------------------------------------------------
    # Verifications (auth codes)
    # ------------------------------------------------------------------

    @abstractmethod
    async def store_verification(
        self, key: str, value: dict, expires_in: int
    ) -> None: ...

    @abstractmethod
    async def get_verification(self, key: str) -> Optional[dict]: ...

    @abstractmethod
    async def delete_verification(self, key: str) -> None: ...

    # ------------------------------------------------------------------
    # Access tokens
    # ------------------------------------------------------------------

    @abstractmethod
    async def store_access_token(self, data: dict[str, Any]) -> None: ...

    @abstractmethod
    async def find_access_token(
        self, token_hash: str
    ) -> Optional[OAuthAccessTokenRow]: ...

    @abstractmethod
    async def revoke_access_token(self, token_hash: str) -> None: ...

    # ------------------------------------------------------------------
    # Refresh tokens
    # ------------------------------------------------------------------

    @abstractmethod
    async def store_refresh_token(self, data: dict[str, Any]) -> None: ...

    @abstractmethod
    async def find_refresh_token(
        self, token_hash: str
    ) -> Optional[OAuthRefreshTokenRow]: ...

    @abstractmethod
    async def revoke_refresh_token(
        self, token_hash: str, revoked_at: datetime
    ) -> None: ...

    @abstractmethod
    async def delete_all_tokens_for_user_client(
        self, user_id: str, client_id: str
    ) -> None: ...

    # ------------------------------------------------------------------
    # Consents
    # ------------------------------------------------------------------

    @abstractmethod
    async def store_consent(self, data: dict[str, Any]) -> None: ...

    @abstractmethod
    async def find_consent(
        self, client_id: str, user_id: str
    ) -> Optional[OAuthConsentRow]: ...

    @abstractmethod
    async def upsert_consent(
        self, client_id: str, user_id: str, scopes: list[str]
    ) -> None: ...

    @abstractmethod
    async def delete_consent(self, id: str) -> None: ...

    # ------------------------------------------------------------------
    # Key pairs
    # ------------------------------------------------------------------

    @abstractmethod
    async def get_key_pair(self, algorithm: str) -> Optional[OAuthKeyPairRow]: ...

    @abstractmethod
    async def store_key_pair(
        self, algorithm: str, private_pem: str, public_pem: str
    ) -> OAuthKeyPairRow: ...


# ---------------------------------------------------------------------------
# SQLAlchemy implementation
# ---------------------------------------------------------------------------


class SQLAlchemyAdapter(StorageAdapter):
    """Concrete adapter backed by an async SQLAlchemy session factory."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._factory = session_factory

    def _session(self) -> AsyncSession:
        return self._factory()

    # ------------------------------------------------------------------
    # Clients
    # ------------------------------------------------------------------

    async def find_client(self, client_id: str) -> Optional[OAuthClientRow]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthClient).where(OAuthClient.client_id == client_id)
            )
            return result.scalar_one_or_none()

    async def create_client(self, data: dict[str, Any]) -> OAuthClientRow:
        async with self._session() as session:
            obj = OAuthClient(
                id=str(uuid.uuid4()),
                **{k: v for k, v in data.items() if hasattr(OAuthClient, k)},
            )
            session.add(obj)
            await session.commit()
            await session.refresh(obj)
            return obj

    async def update_client(
        self, client_id: str, data: dict[str, Any]
    ) -> OAuthClientRow:
        async with self._session() as session:
            update_data = {k: v for k, v in data.items() if hasattr(OAuthClient, k)}
            update_data["updated_at"] = datetime.now(timezone.utc)
            await session.execute(
                update(OAuthClient)
                .where(OAuthClient.client_id == client_id)
                .values(**update_data)
            )
            await session.commit()
            result = await session.execute(
                select(OAuthClient).where(OAuthClient.client_id == client_id)
            )
            return result.scalar_one()

    async def delete_client(self, client_id: str) -> None:
        async with self._session() as session:
            await session.execute(
                delete(OAuthClient).where(OAuthClient.client_id == client_id)
            )
            await session.commit()

    async def find_many_clients(self, where: dict[str, Any]) -> list[OAuthClientRow]:
        async with self._session() as session:
            stmt = select(OAuthClient)
            for key, val in where.items():
                col = getattr(OAuthClient, key, None)
                if col is not None:
                    stmt = stmt.where(col == val)
            result = await session.execute(stmt)
            return list(result.scalars().all())

    # ------------------------------------------------------------------
    # Verifications
    # ------------------------------------------------------------------

    async def store_verification(self, key: str, value: dict, expires_in: int) -> None:
        from datetime import timedelta

        async with self._session() as session:
            exp = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
            # delete existing if any
            await session.execute(
                delete(OAuthVerification).where(OAuthVerification.key == key)
            )
            obj = OAuthVerification(
                id=str(uuid.uuid4()),
                key=key,
                value=value,
                expires_at=exp,
            )
            session.add(obj)
            await session.commit()

    async def get_verification(self, key: str) -> Optional[dict]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthVerification).where(OAuthVerification.key == key)
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            if row.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
                await session.delete(row)
                await session.commit()
                return None
            return row.value

    async def delete_verification(self, key: str) -> None:
        async with self._session() as session:
            await session.execute(
                delete(OAuthVerification).where(OAuthVerification.key == key)
            )
            await session.commit()

    # ------------------------------------------------------------------
    # Access tokens
    # ------------------------------------------------------------------

    async def store_access_token(self, data: dict[str, Any]) -> None:
        async with self._session() as session:
            obj = OAuthAccessToken(
                id=str(uuid.uuid4()),
                **{k: v for k, v in data.items() if hasattr(OAuthAccessToken, k)},
            )
            session.add(obj)
            await session.commit()

    async def find_access_token(self, token_hash: str) -> Optional[OAuthAccessTokenRow]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthAccessToken).where(OAuthAccessToken.token == token_hash)
            )
            return result.scalar_one_or_none()

    async def revoke_access_token(self, token_hash: str) -> None:
        async with self._session() as session:
            await session.execute(
                delete(OAuthAccessToken).where(OAuthAccessToken.token == token_hash)
            )
            await session.commit()

    # ------------------------------------------------------------------
    # Refresh tokens
    # ------------------------------------------------------------------

    async def store_refresh_token(self, data: dict[str, Any]) -> None:
        async with self._session() as session:
            obj = OAuthRefreshToken(
                id=str(uuid.uuid4()),
                **{k: v for k, v in data.items() if hasattr(OAuthRefreshToken, k)},
            )
            session.add(obj)
            await session.commit()

    async def find_refresh_token(
        self, token_hash: str
    ) -> Optional[OAuthRefreshTokenRow]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthRefreshToken).where(OAuthRefreshToken.token == token_hash)
            )
            return result.scalar_one_or_none()

    async def revoke_refresh_token(self, token_hash: str, revoked_at: datetime) -> None:
        async with self._session() as session:
            await session.execute(
                update(OAuthRefreshToken)
                .where(OAuthRefreshToken.token == token_hash)
                .values(revoked=revoked_at)
            )
            await session.commit()

    async def delete_all_tokens_for_user_client(
        self, user_id: str, client_id: str
    ) -> None:
        async with self._session() as session:
            # Find all refresh tokens
            rt_result = await session.execute(
                select(OAuthRefreshToken).where(
                    OAuthRefreshToken.user_id == user_id,
                    OAuthRefreshToken.client_id == client_id,
                )
            )
            for rt in rt_result.scalars().all():
                # Delete associated access tokens
                await session.execute(
                    delete(OAuthAccessToken).where(OAuthAccessToken.refresh_id == rt.id)
                )
            # Delete refresh tokens
            await session.execute(
                delete(OAuthRefreshToken).where(
                    OAuthRefreshToken.user_id == user_id,
                    OAuthRefreshToken.client_id == client_id,
                )
            )
            # Also delete access tokens directly tied to user+client
            await session.execute(
                delete(OAuthAccessToken).where(
                    OAuthAccessToken.user_id == user_id,
                    OAuthAccessToken.client_id == client_id,
                )
            )
            await session.commit()

    # ------------------------------------------------------------------
    # Consents
    # ------------------------------------------------------------------

    async def store_consent(self, data: dict[str, Any]) -> None:
        async with self._session() as session:
            obj = OAuthConsent(
                id=str(uuid.uuid4()),
                **{k: v for k, v in data.items() if hasattr(OAuthConsent, k)},
            )
            session.add(obj)
            await session.commit()

    async def find_consent(
        self, client_id: str, user_id: str
    ) -> Optional[OAuthConsentRow]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthConsent).where(
                    OAuthConsent.client_id == client_id,
                    OAuthConsent.user_id == user_id,
                )
            )
            return result.scalar_one_or_none()

    async def upsert_consent(
        self, client_id: str, user_id: str, scopes: list[str]
    ) -> None:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthConsent).where(
                    OAuthConsent.client_id == client_id,
                    OAuthConsent.user_id == user_id,
                )
            )
            existing = result.scalar_one_or_none()
            now = datetime.now(timezone.utc)
            if existing:
                await session.execute(
                    update(OAuthConsent)
                    .where(OAuthConsent.id == existing.id)
                    .values(scopes=scopes, updated_at=now)
                )
            else:
                obj = OAuthConsent(
                    id=str(uuid.uuid4()),
                    client_id=client_id,
                    user_id=user_id,
                    scopes=scopes,
                    created_at=now,
                    updated_at=now,
                )
                session.add(obj)
            await session.commit()

    async def delete_consent(self, id: str) -> None:
        async with self._session() as session:
            await session.execute(delete(OAuthConsent).where(OAuthConsent.id == id))
            await session.commit()

    # ------------------------------------------------------------------
    # Key pairs
    # ------------------------------------------------------------------

    async def get_key_pair(self, algorithm: str) -> Optional[OAuthKeyPairRow]:
        async with self._session() as session:
            result = await session.execute(
                select(OAuthKeyPair).where(OAuthKeyPair.algorithm == algorithm)
            )
            return result.scalar_one_or_none()

    async def store_key_pair(
        self, algorithm: str, private_pem: str, public_pem: str
    ) -> OAuthKeyPairRow:
        async with self._session() as session:
            obj = OAuthKeyPair(
                id=str(uuid.uuid4()),
                algorithm=algorithm,
                private_key_pem=private_pem,
                public_key_pem=public_pem,
            )
            session.add(obj)
            await session.commit()
            await session.refresh(obj)
            return obj


# ---------------------------------------------------------------------------
# Helper: create tables (for testing / dev)
# ---------------------------------------------------------------------------


async def create_all_tables(engine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


def make_sqlite_adapter(db_url: str = "sqlite+aiosqlite:///:memory:"):
    """Convenience factory for testing with in-memory SQLite."""
    engine = create_async_engine(db_url, echo=False)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return SQLAlchemyAdapter(factory), engine
