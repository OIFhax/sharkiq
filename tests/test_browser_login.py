"""Tests for the browser sign-in (authorization code + PKCE) and refresh-token flows."""
import asyncio
import base64
import hashlib
import json
import urllib.parse
from unittest.mock import AsyncMock

import pytest

from sharkiq import Auth0Client, get_ayla_api
from sharkiq.const import (
    AUTH0_CLIENT_ID,
    AUTH0_REDIRECT_URI,
    AUTH0_URL,
    EU_AUTH0_CLIENT_ID,
    EU_AUTH0_REDIRECT_URI,
    EU_AUTH0_URL,
    EU_LOGIN_URL,
    LOGIN_URL,
)
from sharkiq.exc import SharkIqAuthError, SharkIqReauthRequiredError

CALLBACK = AUTH0_REDIRECT_URI + "?code=abcDEF123_-xyz&state=state123"
AYLA_OK = (200, {"access_token": "ayla-access", "refresh_token": "ayla-refresh", "expires_in": 86400})


def make_id_token(claims: dict) -> str:
    def b64(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'RS256'})}.{b64(claims)}.signature"


ID_TOKEN = make_id_token({"email": "me@example.com", "sub": "auth0|1"})


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    async def text(self):
        return self._body if isinstance(self._body, str) else json.dumps(self._body)

    async def json(self):
        return json.loads(await self.text())

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """Stands in for aiohttp.ClientSession: replies to POSTs by URL and records them."""

    def __init__(self, replies):
        self._replies = replies  # {url suffix: (status, body) or [(status, body), ...]}
        self.posts = []
        self.options = []

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs.get("json")))
        self.options.append(kwargs)
        for suffix, reply in self._replies.items():
            if url.endswith(suffix):
                if isinstance(reply, list):
                    reply = reply.pop(0)
                return FakeResponse(*reply)
        raise AssertionError(f"Unexpected POST to {url}")


class TestAuthorizeUrl:
    def test_pkce_pair(self):
        verifier, challenge = Auth0Client.generate_pkce_pair()
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        assert challenge == expected
        assert 43 <= len(verifier) <= 128
        assert Auth0Client.generate_pkce_pair()[0] != verifier

    @pytest.mark.parametrize(
        "europe, base, client_id, redirect_uri",
        [
            (False, AUTH0_URL, AUTH0_CLIENT_ID, AUTH0_REDIRECT_URI),
            (True, EU_AUTH0_URL, EU_AUTH0_CLIENT_ID, EU_AUTH0_REDIRECT_URI),
        ],
    )
    def test_build_authorize_url(self, europe, base, client_id, redirect_uri):
        url = Auth0Client.build_authorize_url(europe, "challenge123", "state123")
        parsed = urllib.parse.urlparse(url)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}

        assert url.startswith(base + "/authorize?")
        assert query == {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": "openid profile email offline_access",
            "state": "state123",
            "code_challenge": "challenge123",
            "code_challenge_method": "S256",
            "prompt": "login",
        }


class TestParseCallback:
    @pytest.mark.parametrize("europe,redirect", [(False, AUTH0_REDIRECT_URI), (True, EU_AUTH0_REDIRECT_URI)])
    def test_full_callback(self, europe, redirect):
        callback = f"{redirect}?code=code-1&state=nonce"
        assert Auth0Client.parse_callback(callback, "nonce", europe) == "code-1"

    @pytest.mark.parametrize("callback", [
        "abcDEF123_-xyz", "?code=c&state=nonce", "https://elsewhere.invalid/?code=c&state=nonce",
        EU_AUTH0_REDIRECT_URI + "?code=c&state=nonce",
        AUTH0_REDIRECT_URI + "/extra?code=c&state=nonce",
        AUTH0_REDIRECT_URI + "?code=c",
        AUTH0_REDIRECT_URI + "?code=c&state=",
        AUTH0_REDIRECT_URI + "?code=c&state=old",
        AUTH0_REDIRECT_URI + "?code=c&state=nonce&state=nonce",
        AUTH0_REDIRECT_URI + "?code=c&code=d&state=nonce",
        AUTH0_REDIRECT_URI + "?code=&state=nonce",
        AUTH0_REDIRECT_URI + "?code=c&state=nonce#unexpected",
        AUTH0_REDIRECT_URI + "?error=denied&error_description=private&state=nonce",
    ])
    def test_rejects_incomplete_or_unrelated_callbacks(self, callback):
        with pytest.raises(SharkIqAuthError) as error:
            Auth0Client.parse_callback(callback, "nonce", False)
        assert "private" not in str(error.value)

    def test_state_is_required(self):
        with pytest.raises(SharkIqAuthError):
            Auth0Client.parse_callback(CALLBACK, None, False)


class TestDecodeIdToken:
    def test_claims(self):
        assert Auth0Client.decode_id_token_claims(ID_TOKEN)["email"] == "me@example.com"

    @pytest.mark.parametrize("token", ["", "garbage", "a.b.c", None, "a.!!!.c"])
    def test_unreadable(self, token):
        assert Auth0Client.decode_id_token_claims(token) == {}


@pytest.mark.asyncio
class TestTokenRequests:
    async def test_exchange_code(self):
        session = FakeSession({"/oauth/token": (200, {"id_token": ID_TOKEN, "refresh_token": "r1"})})
        data = await Auth0Client.exchange_code(session, False, "code1", "verifier1")

        assert data["refresh_token"] == "r1"
        assert session.posts == [
            (
                AUTH0_URL + "/oauth/token",
                {
                    "grant_type": "authorization_code",
                    "client_id": AUTH0_CLIENT_ID,
                    "code": "code1",
                    "code_verifier": "verifier1",
                    "redirect_uri": AUTH0_REDIRECT_URI,
                },
            )
        ]

    async def test_refresh_tokens_eu(self):
        session = FakeSession({"/oauth/token": (200, {"id_token": ID_TOKEN})})
        await Auth0Client.refresh_tokens(session, True, "r1")

        assert session.posts == [
            (
                EU_AUTH0_URL + "/oauth/token",
                {"grant_type": "refresh_token", "client_id": EU_AUTH0_CLIENT_ID, "refresh_token": "r1"},
            )
        ]

    async def test_rejected_refresh_token_needs_reauth(self):
        body = {"error": "invalid_grant", "error_description": "Unknown or invalid refresh token."}
        session = FakeSession({"/oauth/token": (403, body)})
        with pytest.raises(SharkIqReauthRequiredError, match="HTTP 403"):
            await Auth0Client.refresh_tokens(session, False, "revoked")

    @pytest.mark.parametrize(
        "status, body",
        [
            (429, {"error": "too_many_requests", "error_description": "echoed-private-value"}),
            (429, {"error": "invalid_grant"}),
            (200, {"id_token": 1}), (200, {"id_token": ""}),
            (200, {"id_token": ID_TOKEN, "refresh_token": 1}),
            (500, {"error": "server_error"}),
            (403, "<html>Just a moment...</html>"),
            (200, {"access_token": "no id token"}),
        ],
    )
    async def test_other_failures_are_retryable(self, status, body):
        session = FakeSession({"/oauth/token": (status, body)})
        with pytest.raises(SharkIqAuthError) as err:
            await Auth0Client.refresh_tokens(session, False, "r1")
        assert not isinstance(err.value, SharkIqReauthRequiredError)
        assert "echoed-private-value" not in str(err.value)


@pytest.mark.asyncio
class TestAylaSignIn:
    async def test_sign_in_with_code(self):
        session = FakeSession(
            {
                "/oauth/token": (200, {"id_token": ID_TOKEN, "refresh_token": "r1"}),
                "/api/v1/token_sign_in": AYLA_OK,
            }
        )
        api = get_ayla_api(websession=session)

        assert await api.async_sign_in_with_code("code1", "verifier1") == "ayla-access"
        assert api.auth0_refresh_token == "r1"
        assert api.email == "me@example.com"
        assert api._is_authed
        assert session.posts[1][0] == LOGIN_URL + "/api/v1/token_sign_in"
        assert session.posts[1][1]["token"] == ID_TOKEN

    async def test_sign_in_with_code_requires_refresh_token(self):
        session = FakeSession({"/oauth/token": (200, {"id_token": ID_TOKEN})})
        with pytest.raises(SharkIqAuthError, match="refresh token"):
            await get_ayla_api(websession=session).async_sign_in_with_code("code1", "verifier1")

    async def test_sign_in_with_refresh_token_sends_no_password(self):
        session = FakeSession(
            {"/oauth/token": (200, {"id_token": ID_TOKEN}), "/api/v1/token_sign_in": AYLA_OK}
        )
        updates = []
        api = get_ayla_api(
            username="me@example.com",
            password="ignored-when-a-token-exists",
            websession=session,
            europe=True,
            auth0_refresh_token="r1",
            on_auth0_token_update=updates.append,
        )

        assert await api.async_sign_in() == "ayla-access"
        assert [url for url, _ in session.posts] == [
            EU_AUTH0_URL + "/oauth/token",
            EU_LOGIN_URL + "/api/v1/token_sign_in",
        ]
        assert "ignored-when-a-token-exists" not in json.dumps(session.posts)
        assert updates == []  # token was not rotated
        assert api.auth0_refresh_token == "r1"

    async def test_rotated_refresh_token_is_reported(self):
        session = FakeSession(
            {
                "/oauth/token": [
                    (200, {"id_token": ID_TOKEN, "refresh_token": "r2"}),
                    (200, {"id_token": ID_TOKEN, "refresh_token": "r3"}),
                ],
                "/api/v1/token_sign_in": AYLA_OK,
            }
        )
        updates = []
        api = get_ayla_api(websession=session, auth0_refresh_token="r1", on_auth0_token_update=updates.append)

        await api.async_sign_in()
        await api.async_sign_in()

        assert updates == ["r2", "r3"]
        assert api.auth0_refresh_token == "r3"
        assert session.posts[2][1]["refresh_token"] == "r2"  # second refresh used the rotated token

    async def test_revoked_refresh_token(self):
        session = FakeSession({"/oauth/token": (403, {"error": "invalid_grant"})})
        api = get_ayla_api(websession=session, auth0_refresh_token="revoked")
        with pytest.raises(SharkIqReauthRequiredError):
            await api.async_sign_in()
        assert len(session.posts) == 1  # never reached Ayla, never fell back to a password login

    async def test_no_credentials_at_all(self):
        session = FakeSession({})
        with pytest.raises(SharkIqReauthRequiredError):
            await get_ayla_api(websession=session).async_sign_in()
        assert session.posts == []

    async def test_ayla_rejects_token(self):
        session = FakeSession(
            {"/oauth/token": (200, {"id_token": ID_TOKEN}), "/api/v1/token_sign_in": (500, "Internal error")}
        )
        api = get_ayla_api(websession=session, auth0_refresh_token="r1")
        with pytest.raises(SharkIqAuthError, match="Ayla sign-in failed"):
            await api.async_sign_in()
        assert not api._is_authed


    async def test_concurrent_refreshes_use_successive_tokens(self, monkeypatch):
        session = FakeSession({"/api/v1/token_sign_in": AYLA_OK})
        api = get_ayla_api(websession=session, auth0_refresh_token="original")
        started = asyncio.Event()
        release = asyncio.Event()
        seen = []

        async def refresh(_session, _europe, token, **kwargs):
            seen.append(token)
            if len(seen) == 1:
                started.set()
                await release.wait()
            return {"id_token": ID_TOKEN, "refresh_token": "rotated-" + token}

        monkeypatch.setattr(Auth0Client, "refresh_tokens", refresh)
        first = asyncio.create_task(api.async_sign_in())
        await started.wait()
        second = asyncio.create_task(api.async_sign_in())
        await asyncio.sleep(0)
        release.set()
        assert await asyncio.gather(first, second) == ["ayla-access", "ayla-access"]
        assert seen == ["original", "rotated-original"]
        assert api.auth0_refresh_token == "rotated-rotated-original"

    async def test_legacy_positional_password_sign_in(self, monkeypatch):
        session = FakeSession({"/api/v1/token_sign_in": AYLA_OK})
        api = get_ayla_api("me@example.com", "sample-password", session, False, True)
        legacy_login = AsyncMock()
        monkeypatch.setattr(api, "_legacy_cookie_sign_in", legacy_login)
        assert await api.async_sign_in() == "ayla-access"
        legacy_login.assert_awaited_once_with(session)
        assert session.options[0]["headers"] == api._ayla_login_headers

    async def test_rotation_is_saved_even_when_ayla_is_down(self):
        session = FakeSession({
            "/oauth/token": (200, {"id_token": ID_TOKEN, "refresh_token": "rotated"}),
            "/api/v1/token_sign_in": (503, {"errors": "echoed-private-value"}),
        })
        changes = []
        api = get_ayla_api(websession=session, auth0_refresh_token="old", on_auth0_token_update=changes.append)
        with pytest.raises(SharkIqAuthError) as error:
            await api.async_sign_in()
        assert "echoed-private-value" not in str(error.value)
        assert changes == ["rotated"]
        assert all(req["allow_redirects"] is False and "headers" not in req for req in session.options)

    @pytest.mark.parametrize("body", [
        None, {"access_token": "partial"}, {"refresh_token": "partial"}, {"expires_in": 123},
        {"access_token": "x", "refresh_token": "y", "expires_in": float("inf")},
    ])
    async def test_invalid_ayla_response_keeps_existing_token_set(self, body):
        session = FakeSession({
            "/oauth/token": (200, {"id_token": ID_TOKEN}),
            "/api/v1/token_sign_in": (200, body),
        })
        api = get_ayla_api(websession=session, auth0_refresh_token="old")
        api._set_credentials(*AYLA_OK)
        previous = (api._access_token, api._refresh_token, api.auth_expiration)
        with pytest.raises(SharkIqAuthError):
            await api.async_sign_in()
        assert (api._access_token, api._refresh_token, api.auth_expiration) == previous


def test_missing_id_token_raises_auth_error():
    api = get_ayla_api("me@example.com", "sample-password")
    with pytest.raises(SharkIqAuthError, match="HTTP 200"):
        api._set_id_token(200, {"errors": "sensitive-detail"})


@pytest.mark.parametrize("expiry, expected", [(None, False), (100, True), (4102444800, False)])
def test_id_token_expiry(expiry, expected):
    api = get_ayla_api()
    assert api.auth0_token_expiring_soon is True
    api._store_auth0_tokens({"id_token": make_id_token({"exp": expiry})})
    assert api.auth0_token_expiring_soon is expected
