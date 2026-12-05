"""
Simple implementation of the Ayla networks API

Shark IQ robots use the Ayla networks IoT API to communicate with the device.  Documentation can be
found at:
    - https://developer.aylanetworks.com/apibrowser/
    - https://docs.aylanetworks.com/cloud-services/api-browser/
"""

import asyncio

import aiohttp
import requests

from auth0.authentication import GetToken
from auth0.asyncify import asyncify
from datetime import datetime, timedelta
from typing import Callable, Dict, List, Optional
from .auth0 import Auth0Client
from .const import (
    DEVICE_URL,
    LOGIN_URL,
    AUTH0_HOST,
    SHARK_APP_ID,
    SHARK_APP_SECRET,
    AUTH0_URL,
    AUTH0_TOKEN_URL,
    AUTH0_CLIENT_ID,
    AUTH0_SCOPES,
    BROWSER_USERAGENT,
    EU_DEVICE_URL,
    EU_AUTH0_HOST,
    EU_LOGIN_URL,
    EU_SHARK_APP_ID,
    EU_SHARK_APP_SECRET,
    EU_AUTH0_URL,
    EU_AUTH0_TOKEN_URL,
    EU_AUTH0_CLIENT_ID
)
from .exc import (
    SharkIqAuthError,
    SharkIqAuthExpiringError,
    SharkIqNotAuthedError,
    SharkIqReauthRequiredError,
)
from .fallback_auth import FallbackAuth
from .sharkiq import SharkIqVacuum

_session = None


def get_ayla_api(
    username: Optional[str] = None,
    password: Optional[str] = None,
    websession: Optional[aiohttp.ClientSession] = None,
    europe: bool = False,
    verify_ssl: bool = True,
    auth0_refresh_token: Optional[str] = None,
    on_auth0_token_update: Optional[Callable[[str], None]] = None,
):
    """
    Get an AylaApi object.

    The recommended way to authenticate is a browser sign-in: leave ``password`` unset,
    then either pass the ``auth0_refresh_token`` saved from an earlier sign-in and call
    ``async_sign_in()``, or call ``async_sign_in_with_code()`` with the code from a new
    browser sign-in (see ``Auth0Client.build_authorize_url``).

    Args:
        username: The email address of the user.  Optional for browser sign-in.
        password: The password of the user.  Only used by the legacy scripted login,
            which Auth0 may flag as suspicious and answer by locking the account.
        websession: A websession to use for the API.  If None, a new session will be created.
        europe: If True, use the EU login URL and app ID/secret.
        verify_ssl: Set False to skip TLS certificate verification.
        auth0_refresh_token: Refresh token saved from an earlier browser sign-in.
        on_auth0_token_update: Called with the new refresh token whenever Auth0 issues
            one.  Persist it, since the previous token may stop working.

    Returns:
        An AylaApi object.
    """
    return AylaApi(
        username,
        password,
        EU_SHARK_APP_ID if europe else SHARK_APP_ID,
        EU_AUTH0_CLIENT_ID if europe else AUTH0_CLIENT_ID,
        EU_SHARK_APP_SECRET if europe else SHARK_APP_SECRET,
        websession=websession,
        europe=europe,
        verify_ssl=verify_ssl,
        auth0_refresh_token=auth0_refresh_token,
        on_auth0_token_update=on_auth0_token_update,
    )


class AylaApi:
    """Simple Ayla Networks API wrapper."""

    def __init__(
            self,
            email: Optional[str],
            password: Optional[str],
            app_id: str,
            auth0_client_id: str,
            app_secret: str,
            websession: Optional[aiohttp.ClientSession] = None,
            europe: bool = False,
            verify_ssl: bool = True,
            auth0_refresh_token: Optional[str] = None,
            on_auth0_token_update: Optional[Callable[[str], None]] = None):
        """
        Initialize the AylaApi object.

        Args:
            email: The email address of the user.
            password: The password of the user.
            app_id: The app ID of the Ayla app.
            app_secret: The app secret of the Ayla app.
            websession: A websession to use for the API.  If None, a new session will be created.
            europe: If True, use the EU login URL and app ID/secret.
            auth0_refresh_token: Refresh token saved from an earlier browser sign-in.
            on_auth0_token_update: Called with the new refresh token whenever Auth0 issues one.
        """
        self._email = email
        self._password = password
        self._auth0_id_token = None  # type: Optional[str]
        self._auth0_refresh_token = auth0_refresh_token
        self._on_auth0_token_update = on_auth0_token_update
        self._auth0_lock: Optional[asyncio.Lock] = None
        self._access_token = None  # type: Optional[str]
        self._refresh_token = None  # type: Optional[str]
        self._auth_expiration = None  # type: Optional[datetime]
        self._is_authed = False  # type: bool
        self._app_id = app_id
        self._auth0_client_id = auth0_client_id
        self._app_secret = app_secret
        self.websession = websession
        self.europe = europe
        # Allow disabling SSL verification if the Ayla host presents a mismatched cert in some environments.
        self.verify_ssl = verify_ssl

    async def ensure_session(self) -> aiohttp.ClientSession:
        """
        Ensure that we have an aiohttp ClientSession.
        
        Returns:
            An aiohttp ClientSession.
        """
        if self.websession is None:
            self.websession = aiohttp.ClientSession()
        return self.websession

    @property
    def _login_data(self) -> Dict[str, Dict]:
        """
        Prettily formatted data for the login flow.
        
        Returns:
            A dict containing the login data.
        """
        return {
            "app_id": self._app_id,
            "app_secret": self._app_secret,
            "token": self._auth0_id_token
        }
    
    @property
    def _auth0_login_data(self) -> Dict[str, Dict]:
        """
        Prettily formatted data for the Auth0 login flow.
        
        Returns:
            A dict containing the login data.
        """
        return {
            "grant_type": "password",
            "client_id": self._auth0_client_id,
            "username": self._email,
            "password": self._password,
            "scope": AUTH0_SCOPES
        }
    
    @property
    def _auth0_login_headers(self) -> Dict[str, Dict]:
        """
        Headers for the Auth0 login flow.
        
        Returns:
            A dict containing the headers to send for the Auth0 login flow.
        """
        return {
            "Accept": "application/json, text/plain, */*",
            "Accept-Encoding": "gzip, deflate, br, zstd",
            "Accept-Language": "en-US,en;q=0.9",
            "Content-Type": "application/json",
            "dnt": "1",
            "Host": EU_AUTH0_HOST if self.europe else AUTH0_HOST,
            "Origin": EU_AUTH0_URL if self.europe else AUTH0_URL,
            "Priority": "u=1, i",
            "Referrer": EU_AUTH0_URL if self.europe else AUTH0_URL + "/",
            "Sec-Ch-Ua": '"Chrome";v="137", "Chromium";v="137", "Not A;Brand";v="24"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"macOS"',
            "Sec-Fetch-Dest": "empty",
            "Sec-Fetch-Mode": "cors",
            "Sec-Fetch-Site": "same-origin",
            "Sec-Gpc": "1",
            "User-Agent": BROWSER_USERAGENT
        }
    
    @property
    def _ayla_login_headers(self) -> Dict[str, Dict]:
        """
        Headers for the Ayla login flow.
        
        Returns:
            A dict containing the headers to send for the Ayla login flow.
        """
        return {
            "Content-Type": "application/json",
            "User-Agent": BROWSER_USERAGENT
        }

    def _set_credentials(self, status_code: int, login_result: Dict):
        """
        Update the internal credentials store.
        
        Args:
            status_code: The status code of the login response.
            login_result: The result of the login response.
        """
        if not isinstance(login_result, dict):
            raise SharkIqAuthError(f"Ayla sign-in failed: HTTP {status_code}")
        if status_code == 404 and isinstance(login_result.get("errors"), str):
            raise SharkIqAuthError(login_result["errors"] + " (Confirm app_id and app_secret are correct)")
        elif status_code == 401 and isinstance(login_result.get("errors"), str):
            raise SharkIqAuthError(login_result["errors"])
        access_token = login_result.get("access_token")
        refresh_token = login_result.get("refresh_token")
        expires_in = login_result.get("expires_in")
        if (not 200 <= status_code < 300
                or not isinstance(access_token, str) or not access_token
                or not isinstance(refresh_token, str) or not refresh_token
                or type(expires_in) not in (int, float)):
            raise SharkIqAuthError(f"Ayla sign-in failed: HTTP {status_code}")
        try:
            expiration = datetime.now() + timedelta(seconds=expires_in)
        except (OverflowError, ValueError):
            raise SharkIqAuthError(f"Ayla sign-in returned an invalid expiry: HTTP {status_code}") from None
        self._access_token = access_token
        self._refresh_token = refresh_token
        self._auth_expiration = expiration
        self._is_authed = True

    def _set_id_token(self, status_code: int, login_result: Dict):
        """
        Update the ID token.

        Args:
            status_code: The status code of the login response.
            login_result: The result of the login response.
        """
        if not isinstance(login_result, dict):
            raise SharkIqAuthError(f"Auth0 sign-in failed: HTTP {status_code}")
        description = login_result.get("error_description")
        if isinstance(description, str):
            if status_code == 401 and login_result.get("error") == "requires_verification":
                raise SharkIqAuthError(description + ". Auth request flagged for verification.")
            if status_code == 401:
                raise SharkIqAuthError(description + ". Confirm credentials are correct.")
            if status_code in (400, 403):
                raise SharkIqAuthError(description)
        token = login_result.get("id_token")
        if not 200 <= status_code < 300 or not isinstance(token, str) or not token:
            raise SharkIqAuthError(f"Auth0 sign-in failed: HTTP {status_code}")
        self._auth0_id_token = token

    async def async_set_cookie(self):
        """
        Query Auth0 to set session cookies [required for Auth0 support]
        """
        initial_url = self.gen_fallback_url()
        ayla_client = await self.ensure_session()
        async with ayla_client.get(initial_url, allow_redirects=False, headers=self._auth0_login_headers, ssl=self.verify_ssl) as auth0_resp:
            ayla_client.cookie_jar.update_cookies(auth0_resp.cookies)

    async def _password_grant_sign_in(self, ayla_client: aiohttp.ClientSession):
        """
        Auth0 password grant -> Ayla token_sign_in using aiohttp.
        """
        token_url = EU_AUTH0_TOKEN_URL if self.europe else AUTH0_TOKEN_URL
        payload = {
            "grant_type": "password",
            "client_id": EU_AUTH0_CLIENT_ID if self.europe else AUTH0_CLIENT_ID,
            "username": self._email,
            "password": self._password,
            "scope": AUTH0_SCOPES,
        }
        async with ayla_client.post(
            token_url,
            json=payload,
            headers={"Content-Type": "application/json"},
            ssl=self.verify_ssl,
            timeout=15,
        ) as resp:
            if resp.status >= 400:
                raise SharkIqAuthError(f"Auth0 password grant failed: {resp.status} {await resp.text()}")
            auth0_json = await resp.json()
        if "id_token" not in auth0_json:
            raise SharkIqAuthError("Auth0 response missing id_token")
        self._set_id_token(resp.status, auth0_json)

    async def _legacy_cookie_sign_in(self, ayla_client: aiohttp.ClientSession, force_auth0_sdk: bool = False):
        """
        Legacy Auth0 browser-style flow to obtain id_token.
        """
        try:
            if force_auth0_sdk or self.europe:
                AsyncGetToken = asyncify(GetToken)
                get_token = AsyncGetToken(EU_AUTH0_HOST if self.europe else AUTH0_HOST, EU_AUTH0_CLIENT_ID if self.europe else AUTH0_CLIENT_ID)
                auth_result = await get_token.login_async(
                    username=self._email,
                    password=self._password,
                    grant_type='password',
                    scope=AUTH0_SCOPES
                )
                self._auth0_id_token = auth_result["id_token"]
            else:
                auth_result = await Auth0Client.do_auth0_login(
                    ayla_client,
                    self.europe,
                    self._email,
                    self._password
                )
                self._auth0_id_token = auth_result["id_token"]
        except Exception as err:
            if not force_auth0_sdk:
                # Retry with Auth0 SDK path as a last resort
                return await self._legacy_cookie_sign_in(ayla_client, force_auth0_sdk=True)
            raise err

    @property
    def auth0_refresh_token(self) -> Optional[str]:
        """
        The Auth0 refresh token from a browser sign-in, to be saved for next time.

        Returns:
            The refresh token, or None if no browser sign-in has happened.
        """
        return self._auth0_refresh_token

    @property
    def auth0_id_token(self) -> Optional[str]:
        """
        The current Auth0 id_token, which also authenticates to Shark's newer device service.
        """
        return self._auth0_id_token

    @property
    def auth0_token_expiring_soon(self) -> bool:
        """Return whether the current ID token is absent or expires within five minutes."""
        if not self._auth0_id_token:
            return True
        expires_at = Auth0Client.decode_id_token_claims(self._auth0_id_token).get("exp")
        if not isinstance(expires_at, (int, float)):
            return False
        return datetime.now().timestamp() >= expires_at - 300

    @property
    def email(self) -> Optional[str]:
        """
        The account's email address, as given or as reported by Auth0 after sign-in.
        """
        return self._email

    def _store_auth0_tokens(self, token_data: Dict):
        """
        Keep the tokens from an Auth0 token response.

        Args:
            token_data: The response of a code exchange or token refresh.
        """
        self._auth0_id_token = token_data["id_token"]
        email = Auth0Client.decode_id_token_claims(self._auth0_id_token).get("email")
        if isinstance(email, str) and email:
            self._email = email
        new_refresh_token = token_data.get("refresh_token")
        if isinstance(new_refresh_token, str) and new_refresh_token and new_refresh_token != self._auth0_refresh_token:
            self._auth0_refresh_token = new_refresh_token
            if self._on_auth0_token_update is not None:
                self._on_auth0_token_update(new_refresh_token)

    @property
    def _browser_auth_lock(self) -> asyncio.Lock:
        """Create the lock on the event loop that performs the first token exchange."""
        if self._auth0_lock is None:
            self._auth0_lock = asyncio.Lock()
        return self._auth0_lock

    async def async_sign_in_with_code(self, code: str, code_verifier: str):
        """
        Finish a browser sign-in and authenticate to the Ayla API.

        Args:
            code: The authorization code, from ``Auth0Client.parse_callback``.
            code_verifier: The verifier half of the PKCE pair used for the login URL.

        Returns:
            The Ayla access token.  ``auth0_refresh_token`` is set afterwards.
        """
        async with self._browser_auth_lock:
            ayla_client = await self.ensure_session()
            token_data = await Auth0Client.exchange_code(
                ayla_client, self.europe, code, code_verifier, verify_ssl=self.verify_ssl
            )
            if not isinstance(token_data.get("refresh_token"), str) or not token_data["refresh_token"]:
                raise SharkIqAuthError("Auth0 did not return a refresh token")
            self._store_auth0_tokens(token_data)
            return await self._ayla_token_sign_in(ayla_client)

    async def async_sign_in(self):
        """
        Authenticate to Ayla API asynchronously.

        Browser-authorized clients refresh their stored token. Clients created with
        only a username and password use their existing sign-in flow.

        Raises:
            SharkIqReauthRequiredError: A new browser sign-in is needed.
            SharkIqAuthError: Any other authentication failure.
        """
        if self._auth0_refresh_token:
            # A refresh token can rotate on every use. A second request must use its successor.
            async with self._browser_auth_lock:
                return await self._refresh_browser_session()
        if self._password is None or self._email is None:
            raise SharkIqReauthRequiredError("Sign in with a browser first")

        ayla_client = await self.ensure_session()
        await self._legacy_cookie_sign_in(ayla_client)
        return await self._ayla_token_sign_in(ayla_client, legacy=True)

    async def _refresh_browser_session(self):
        """Refresh the signed-in browser session and exchange the new ID token."""
        ayla_client = await self.ensure_session()
        token_data = await Auth0Client.refresh_tokens(
            ayla_client, self.europe, self._auth0_refresh_token, verify_ssl=self.verify_ssl
        )
        self._store_auth0_tokens(token_data)
        return await self._ayla_token_sign_in(ayla_client)

    async def _ayla_token_sign_in(self, ayla_client: aiohttp.ClientSession, *, legacy: bool = False):
        """
        Exchange the Auth0 id_token for Ayla credentials.

        Returns:
            The Ayla access token.
        """
        login_data = self._login_data
        login_url = f"{EU_LOGIN_URL if self.europe else LOGIN_URL}/api/v1/token_sign_in"
        request_options = {"headers": self._ayla_login_headers} if legacy else {"allow_redirects": False}
        async with ayla_client.post(
            login_url, json=login_data, ssl=self.verify_ssl, timeout=15, **request_options
        ) as r2:
            if not legacy and not 200 <= r2.status < 300:
                raise SharkIqAuthError(f"Ayla sign-in failed: HTTP {r2.status}")
            try:
                login_json = await r2.json()
            except (aiohttp.ContentTypeError, ValueError):
                login_json = {"errors": await r2.text()} if legacy else {}
            self._set_credentials(r2.status, login_json)
        return self._access_token


    async def async_refresh_auth(self):
        """
        Refresh the authentication synchronously.
        """
        refresh_data = {"user": {"refresh_token": self._refresh_token}}
        ayla_client = await self.ensure_session()
        url = f"{EU_LOGIN_URL if self.europe else LOGIN_URL}/users/refresh_token.json"
        options = ({"ssl": self.verify_ssl, "allow_redirects": False} if self._auth0_refresh_token
                   else {"headers": self._ayla_login_headers})
        async with ayla_client.post(url, json=refresh_data, **options) as resp:
            if self._auth0_refresh_token and not 200 <= resp.status < 300:
                raise SharkIqAuthError(f"Ayla token refresh failed: HTTP {resp.status}")
            self._set_credentials(resp.status, await resp.json())

    @property
    def sign_out_data(self) -> Dict:
        """
        Payload for the sign_out call.
        
        Returns:
            A dict containing the sign out data.
        """
        return {"user": {"access_token": self._access_token}}

    def _clear_auth(self):
        """
        Clear authentication state.
        """
        self._is_authed = False
        self._access_token = None
        self._refresh_token = None
        self._auth_expiration = None

    async def async_sign_out(self):
        """
        Sign out and invalidate the access token.
        """
        ayla_client = await self.ensure_session()
        async with ayla_client.post(f"{EU_LOGIN_URL if self.europe else LOGIN_URL:s}/users/sign_out.json", json=self.sign_out_data) as _:
            pass
        self._clear_auth()

    def gen_fallback_url(self):
        """
        Generate a URL for the fallback authentication flow.
        
        Returns:
            The URL for the fallback authentication flow.
        """
        return FallbackAuth.GenerateFallbackAuthURL(self.europe)

    @property
    def auth_expiration(self) -> Optional[datetime]:
        """
        Get the time at which the authentication expires.
        
        Returns:
            The time at which the authentication expires.
        """
        if not self._is_authed:
            return None
        elif self._auth_expiration is None:  # This should not happen, but let's be ready if it does...
            raise SharkIqNotAuthedError("Invalid state.  Please reauthorize.")
        else:
            return self._auth_expiration

    @property
    def token_expired(self) -> bool:
        """
        Return true if the token has already expired.
        
        Returns:
            True if the token has already expired.
        """
        if self.auth_expiration is None:
            return True
        return datetime.now() > self.auth_expiration

    @property
    def token_expiring_soon(self) -> bool:
        """
        Return true if the token will expire soon.
        
        Returns:
            True if the token will expire soon.
        """
        if self.auth_expiration is None:
            return True
        return datetime.now() > self.auth_expiration - timedelta(seconds=600)  # Prevent timeout immediately following

    def check_auth(self, raise_expiring_soon=True):
        """
        Confirm authentication status.
        
        Args:
            raise_expiring_soon: Raise an exception if the token will expire soon.

        Raises:
            SharkIqAuthExpiringError: If the token will expire soon.
            SharkIqAuthError: If the token has already expired.
        """
        if not self._access_token or not self._is_authed or self.token_expired:
            self._is_authed = False
            raise SharkIqNotAuthedError()
        elif raise_expiring_soon and self.token_expiring_soon:
            raise SharkIqAuthExpiringError()

    @property
    def auth_header(self) -> Dict[str, str]:
        """
        Get the authorization header.

        Returns:
            The authorization header.
        """
        self.check_auth()
        return {"Authorization": f"auth_token {self._access_token:s}"}

    def _get_headers(self, fn_kwargs) -> Dict[str, str]:
        """
        Extract the headers element from fn_kwargs, removing it if it exists
        and updating with self.auth_header.

        Args:
            fn_kwargs: The kwargs passed to the function.

        Returns:
            The headers.
        """
        try:
            headers = fn_kwargs['headers']
        except KeyError:
            headers = {}
        else:
            del fn_kwargs['headers']
        headers.update(self.auth_header)
        return headers

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        """
        Make a request to the Ayla API.

        Args:
            method: The HTTP method to use.
            url: The URL to request.
            **kwargs: Additional keyword arguments to pass to requests.

        Returns:
            The response from the request.
        """
        headers = self._get_headers(kwargs)
        return requests.request(method, url, headers=headers, verify=self.verify_ssl, **kwargs)

    async def async_request(self, http_method: str, url: str, **kwargs):
        """
        Make a request to the Ayla API.
        
        Args:
            http_method: The HTTP method to use.
            url: The URL to request.
            **kwargs: Additional keyword arguments to pass to requests.

        Returns:
            The response from the request.
        """
        ayla_client = await self.ensure_session()
        headers = self._get_headers(kwargs)
        result = ayla_client.request(http_method, url, headers=headers, ssl=self.verify_ssl, **kwargs)

        return result

    def list_devices(self) -> List[Dict]:
        """
        List the devices on the account.

        Returns:
            A list of devices.
        """
        resp = self.request("get", f"{EU_DEVICE_URL if self.europe else DEVICE_URL:s}/apiv1/devices.json")
        devices = resp.json()
        if resp.status_code == 401:
            raise SharkIqAuthError(devices["error"]["message"])
        return [d["device"] for d in devices]

    async def async_list_devices(self) -> List[Dict]:
        """
        List the devices on the account.

        Returns:
            A list of devices.
        """
        async with await self.async_request("get", f"{EU_DEVICE_URL if self.europe else DEVICE_URL:s}/apiv1/devices.json") as resp:
            devices = await resp.json()
            if resp.status == 401:
                raise SharkIqAuthError(devices["error"]["message"])
        return [d["device"] for d in devices]

    def get_devices(self, update: bool = True) -> List[SharkIqVacuum]:
        """
        Get the devices on the account.
        
        Args:
            update: Update the device list if it is out of date.

        Returns:
            A list of devices.
        """
        devices = [SharkIqVacuum(self, d, europe=self.europe) for d in self.list_devices()]
        if update:
            for device in devices:
                device.get_metadata()
                device.update()
        return devices

    async def async_get_devices(self, update: bool = True) -> List[SharkIqVacuum]:
        """
        Get the devices on the account.

        Args:
            update: Update the device list if it is out of date.
        
        Returns:
            A list of devices.
        """
        devices = [SharkIqVacuum(self, d, europe=self.europe) for d in await self.async_list_devices()]
        if update:
            for device in devices:
                await device.async_get_metadata()
                await device.async_update()
        return devices
    
    async def async_close_session(self):
        """
        Close the shared aiohttp ClientSession.

        This should be called when you are finished with the AylaApi object.
        """
        shared_session = self.ensure_session()
        if shared_session is not None:
            shared_session.close()
