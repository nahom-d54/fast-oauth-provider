"""Test fixtures and shared setup."""

from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Optional

import pytest
import pytest_asyncio
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from fastapi_oauth_provider import OAuthOptions, SQLAlchemyAdapter
from fastapi_oauth_provider.crypto import generate_random_token, hash_client_secret
from fastapi_oauth_provider.jwt_utils import generate_rsa_key_pair
from fastapi_oauth_provider.provider import oauth_provider
from fastapi_oauth_provider.schema import Base

# ---------------------------------------------------------------------------
# Database fixtures
# ---------------------------------------------------------------------------

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"


@pytest_asyncio.fixture
async def engine():
    eng = create_async_engine(TEST_DB_URL, echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def session_factory(engine):
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture
async def adapter(session_factory):
    return SQLAlchemyAdapter(session_factory)


# ---------------------------------------------------------------------------
# Key pair fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def rsa_key_pair():
    return generate_rsa_key_pair()


@pytest.fixture
def private_key(rsa_key_pair):
    return rsa_key_pair[0]


@pytest.fixture
def public_key(rsa_key_pair):
    return rsa_key_pair[1]


# ---------------------------------------------------------------------------
# OAuth options fixtures
# ---------------------------------------------------------------------------

PAIRWISE_SECRET = "a" * 32  # 32-char secret


@pytest.fixture
def options(private_key, public_key):
    return OAuthOptions(
        login_page="http://testserver/login",
        consent_page="http://testserver/consent",
        scopes=["openid", "profile", "email", "offline_access"],
        private_key=private_key,
        public_key=public_key,
        pairwise_secret=PAIRWISE_SECRET,
        allow_dynamic_client_registration=True,
        allow_unauthenticated_client_registration=True,
    )


@pytest.fixture
def options_no_pkce(private_key, public_key):
    """Options where PKCE is not required by default."""
    return OAuthOptions(
        login_page="http://testserver/login",
        consent_page="http://testserver/consent",
        scopes=["openid", "profile", "email", "offline_access"],
        private_key=private_key,
        public_key=public_key,
    )


# ---------------------------------------------------------------------------
# User / session stubs
# ---------------------------------------------------------------------------

TEST_USER_ID = "user-123"
TEST_SESSION_ID = "session-abc"


class FakeSession:
    def __init__(self, user_id: str, session_id: str):
        self.user_id = user_id
        self.id = session_id


def make_get_current_user(user_id: Optional[str] = TEST_USER_ID):
    async def get_current_user(request: Request):
        if user_id is None:
            raise Exception("Not authenticated")
        return user_id

    return get_current_user


def make_get_current_session(user_id: Optional[str] = TEST_USER_ID):
    async def get_current_session(request: Request):
        if user_id is None:
            raise Exception("Not authenticated")
        return FakeSession(user_id, TEST_SESSION_ID)

    return get_current_session


# ---------------------------------------------------------------------------
# App + client fixture
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def app(adapter, options, private_key, public_key):
    application = FastAPI()
    router = oauth_provider(
        options=options,
        adapter=adapter,
        get_current_user=make_get_current_user(),
        get_current_session=make_get_current_session(),
        private_key=private_key,
        public_key=public_key,
    )
    application.include_router(router)
    # Simulate startup
    for handler in application.router.on_startup:
        await handler()
    return application


@pytest_asyncio.fixture
async def client(app):
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as ac:
        yield ac


# ---------------------------------------------------------------------------
# Client record helpers
# ---------------------------------------------------------------------------


async def create_confidential_client(adapter, **kwargs) -> dict:
    """Create a standard confidential client in the DB. Returns dict with raw secret."""
    raw_secret = generate_random_token(16)
    stored_secret = hash_client_secret(raw_secret)
    data = {
        "client_id": kwargs.get("client_id", "conf-client-" + secrets.token_hex(4)),
        "client_secret": stored_secret,
        "name": "Test Confidential Client",
        "redirect_uris": kwargs.get("redirect_uris", ["http://testserver/callback"]),
        "post_logout_redirect_uris": [],
        "scopes": ["openid", "profile", "email", "offline_access"],
        "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_basic",
        "subject_type": "public",
        "contacts": [],
        "public": False,
        "skip_consent": kwargs.get("skip_consent", True),
        "enable_end_session": True,
        "require_pkce": kwargs.get("require_pkce", True),
        "disabled": False,
        "user_id": kwargs.get("user_id", TEST_USER_ID),
    }
    data.update({k: v for k, v in kwargs.items() if k not in data})
    client = await adapter.create_client(data)
    return {"client": client, "raw_secret": raw_secret, "client_id": client.client_id}


async def create_public_client(adapter, **kwargs) -> dict:
    """Create a public PKCE client. No secret."""
    data = {
        "client_id": kwargs.get("client_id", "pub-client-" + secrets.token_hex(4)),
        "client_secret": None,
        "name": "Test Public Client",
        "redirect_uris": kwargs.get("redirect_uris", ["http://testserver/callback"]),
        "post_logout_redirect_uris": [],
        "scopes": ["openid", "profile", "email", "offline_access"],
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "subject_type": "public",
        "contacts": [],
        "public": True,
        "skip_consent": kwargs.get("skip_consent", True),
        "enable_end_session": True,
        "require_pkce": True,
        "disabled": False,
        "user_id": kwargs.get("user_id", TEST_USER_ID),
    }
    data.update({k: v for k, v in kwargs.items() if k not in data})
    client = await adapter.create_client(data)
    return {"client": client, "client_id": client.client_id}


# ---------------------------------------------------------------------------
# PKCE helpers
# ---------------------------------------------------------------------------


def make_pkce_pair():
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge
