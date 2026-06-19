"""SSO login base dependency."""

import asyncio
import json
import logging
import os
import warnings
from collections.abc import Callable
from types import TracebackType
from typing import Any, ClassVar, Literal, ParamSpec, TypedDict, TypeVar, overload
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pydantic
from oauthlib.oauth2 import WebApplicationClient
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import RedirectResponse

from fastapi_sso.pkce import get_pkce_challenge_pair
from fastapi_sso.state import InMemoryStateBackend, StateBackend, generate_random_state

logger = logging.getLogger(__name__)

T = TypeVar("T")
P = ParamSpec("P")


def _decode_id_token(id_token: str, verify: bool = False) -> dict:
    return jwt.decode(id_token, options={"verify_signature": verify})


class DiscoveryDocument(TypedDict):
    """Discovery document."""

    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str


class UnsetStateWarning(UserWarning):
    """Warning about unset state parameter."""


class ReusedOauthClientWarning(UserWarning):
    """Warning about reused oauth client instance."""


class SSOLoginError(HTTPException):
    """Raised when any login-related error ocurrs.

    Such as when user is not verified or if there was an attempt for fake login.
    """


class InvalidRefreshTokenError(SSOLoginError):
    """Raised when a refresh token is invalid or doesn't match the stored session."""


class ProductionConfigError(Exception):
    """Raised when production configuration is invalid (e.g., using in-memory backend in prod)."""


class OpenID(pydantic.BaseModel):
    """Class (schema) to represent information got from sso provider in a common form."""

    id: str | None = None
    email: pydantic.EmailStr | None = None
    first_name: str | None = None
    last_name: str | None = None
    display_name: str | None = None
    picture: str | None = None
    provider: str | None = None
    refresh_token: str | None = None
    unverified: bool = False
    email_verified: bool | None = None


class SecurityWarning(UserWarning):
    """Raised when insecure usage is detected"""


def requires_async_context(func: Callable[P, T]) -> Callable[P, T]:
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
        if not args or not isinstance(args[0], SSOBase):
            return func(*args, **kwargs)
        if not args[0]._in_stack:
            warnings.warn(
                "Please make sure you are using SSO provider in an async context (using 'async with provider:'). "
                "See https://github.com/tomasvotava/fastapi-sso/issues/186 for more information.",
                category=SecurityWarning,
                stacklevel=1,
            )
        return func(*args, **kwargs)

    return wrapper


class SSOBase:
    """Base class for all SSO providers."""

    provider: str = NotImplemented
    client_id: str = NotImplemented
    client_secret: str = NotImplemented
    redirect_uri: pydantic.AnyHttpUrl | str | None = NotImplemented
    scope: ClassVar[list[str]] = []
    additional_headers: ClassVar[dict[str, Any] | None] = None
    uses_pkce: bool = False
    requires_state: bool = False
    use_id_token_for_user_info: ClassVar[bool] = False
    use_basic_auth: ClassVar[bool] = True
    userinfo_mapping: ClassVar[dict[str, str | Callable[[dict], Any]]] = {}
    email_verified_field: ClassVar[str | None] = None

    _pkce_challenge_length: int = 96

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: pydantic.AnyHttpUrl | str | None = None,
        allow_insecure_http: bool = False,
        use_state: bool = False,
        scope: list[str] | None = None,
        state_backend: StateBackend | None = None,
        environment: Literal["dev", "prod"] = "dev",
    ):
        """Base class (mixin) for all SSO providers.

        Args:
            client_id: OAuth client ID.
            client_secret: OAuth client secret.
            redirect_uri: Redirect URI for OAuth callback.
            allow_insecure_http: Allow HTTP (non-HTTPS) for development.
            use_state: Deprecated, use state parameter in methods instead.
            scope: List of OAuth scopes.
            state_backend: Pluggable state/session storage backend. If None, uses
                in-memory backend in dev environment; prod environment requires explicit backend.
            environment: Runtime environment - 'dev' or 'prod'. In prod, an explicit
                state_backend must be provided and it cannot be InMemoryStateBackend.

        Raises:
            ProductionConfigError: If environment is 'prod' and state_backend is None
                or is an instance of InMemoryStateBackend.
        """
        self.client_id: str = client_id
        self.client_secret: str = client_secret
        self.redirect_uri: pydantic.AnyHttpUrl | str | None = redirect_uri
        self.allow_insecure_http: bool = allow_insecure_http
        self._login_lock = asyncio.Lock()
        self._in_stack = False
        self._oauth_client: WebApplicationClient | None = None
        self._generated_state: str | None = None
        self.environment: Literal["dev", "prod"] = environment

        if self.allow_insecure_http:
            logger.debug("Initializing %s with allow_insecure_http=True", self.__class__.__name__)
            os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"

        # TODO: Remove use_state argument and attribute
        if use_state:
            warnings.warn(
                (
                    "Argument 'use_state' of SSOBase's constructor is deprecated and will be removed in "
                    "future releases. Use 'state' argument of individual methods instead."
                ),
                DeprecationWarning,
            )
        self._scope = scope or self.scope
        self._refresh_token: str | None = None
        self._id_token: str | None = None
        self._state: str | None = None
        self._pkce_code_challenge: str | None = None
        self._pkce_code_verifier: str | None = None
        self._pkce_challenge_method = "S256"

        if state_backend is None:
            if self.environment == "prod":
                raise ProductionConfigError(
                    "In production environment, an explicit state_backend must be provided. "
                    "InMemoryStateBackend is not suitable for production use."
                )
            self._state_backend: StateBackend = InMemoryStateBackend()
        else:
            if self.environment == "prod" and isinstance(state_backend, InMemoryStateBackend):
                raise ProductionConfigError(
                    "InMemoryStateBackend is not suitable for production use. "
                    "Please provide a production-grade state backend (e.g., Redis, database)."
                )
            self._state_backend = state_backend

    @property
    def state(self) -> str | None:
        """Retrieves the state as it was returned from the server.

        Warning:
            This will emit a warning if the state is unset, implying either that
            the server didn't return a state or `verify_and_process` hasn't been
            called yet.

        Returns:
            Optional[str]: The state parameter returned from the server.
        """
        if self._state is None:
            warnings.warn(
                "'state' parameter is unset. This means the server either "
                "didn't return state (was this expected?) or 'verify_and_process' hasn't been called yet.",
                UnsetStateWarning,
            )
        return self._state

    @property
    @requires_async_context
    def oauth_client(self) -> WebApplicationClient:
        """Retrieves the OAuth Client to aid in generating requests and parsing responses.

        Raises:
            NotImplementedError: If the provider is not supported or `client_id` is not set.

        Returns:
            WebApplicationClient: OAuth client instance.
        """
        if self.client_id == NotImplemented:
            raise NotImplementedError(f"Provider {self.provider} not supported")  # pragma: no cover
        if self._oauth_client is None:
            self._oauth_client = WebApplicationClient(self.client_id)
        return self._oauth_client

    @property
    @requires_async_context
    def access_token(self) -> str | None:
        """Retrieves the access token from token endpoint.

        Returns:
            Optional[str]: The access token if available.
        """
        return self.oauth_client.access_token

    @property
    @requires_async_context
    def refresh_token(self) -> str | None:
        """Retrieves the refresh token if returned from provider.

        Returns:
            Optional[str]: The refresh token if available.
        """
        return self._refresh_token or self.oauth_client.refresh_token

    @property
    @requires_async_context
    def id_token(self) -> str | None:
        """Retrieves the id token if returned from provider.

        Returns:
            Optional[str]: The id token if available.
        """
        return self._id_token

    def _normalize_userinfo_response(self, response: dict) -> OpenID:
        """Normalize a userinfo response using the provider's field mapping.

        This is the normalization middle layer that converts raw provider
        responses into standardized OpenID objects using the userinfo_mapping
        table. It also handles email verification checks and marks the OpenID
        as unverified when appropriate instead of raising an error.

        Args:
            response: The raw response dict from the userinfo endpoint.

        Returns:
            OpenID: The normalized user information. The `unverified` flag
                will be set to True if email verification fails or is missing
                (and the provider has an email_verified_field configured).
        """
        openid_data: dict[str, Any] = {}

        for openid_field, source in self.userinfo_mapping.items():
            value = source(response) if callable(source) else response.get(source)
            if value is not None:
                openid_data[openid_field] = value

        openid_data["provider"] = self.provider

        if self.email_verified_field:
            email_verified = response.get(self.email_verified_field)
            openid_data["email_verified"] = bool(email_verified)
            if not email_verified:
                openid_data["unverified"] = True

        return OpenID(**openid_data)

    async def openid_from_response(self, response: dict, session: httpx.AsyncClient | None = None) -> OpenID:
        """Converts a response from the provider's user info endpoint to an OpenID object.

        By default, uses the userinfo_mapping table to normalize fields.
        Providers can override this method for custom logic.

        Args:
            response (dict): The response from the user info endpoint.
            session (Optional[httpx.AsyncClient]): The HTTPX AsyncClient session.

        Raises:
            NotImplementedError: If the provider has no mapping and no custom implementation.

        Returns:
            OpenID: The user information in a standardized format.
        """
        if self.userinfo_mapping:
            return self._normalize_userinfo_response(response)
        raise NotImplementedError(f"Provider {self.provider} not supported")

    async def openid_from_token(self, id_token: dict, session: httpx.AsyncClient | None = None) -> OpenID:
        """Converts an ID token from the provider's token endpoint to an OpenID object.

        Args:
            id_token (dict): The id token data retrieved from the token endpoint.
            session: (Optional[httpx.AsyncClient]): The HTTPX AsyncClient session.

        Returns:
            OpenID: The user information in a standardized format.
        """
        raise NotImplementedError(f"Provider {self.provider} not supported")

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Retrieves the discovery document containing useful URLs.

        Raises:
            NotImplementedError: If the provider is not supported.

        Returns:
            DiscoveryDocument: A dictionary containing important endpoints like authorization, token and userinfo.
        """
        raise NotImplementedError(f"Provider {self.provider} not supported")

    @property
    async def authorization_endpoint(self) -> str | None:
        """Return `authorization_endpoint` from discovery document."""
        discovery = await self.get_discovery_document()
        return discovery.get("authorization_endpoint")

    @property
    async def token_endpoint(self) -> str | None:
        """Return `token_endpoint` from discovery document."""
        discovery = await self.get_discovery_document()
        return discovery.get("token_endpoint")

    @property
    async def userinfo_endpoint(self) -> str | None:
        """Return `userinfo_endpoint` from discovery document."""
        discovery = await self.get_discovery_document()
        return discovery.get("userinfo_endpoint")

    async def get_login_url(
        self,
        *,
        redirect_uri: pydantic.AnyHttpUrl | str | None = None,
        params: dict[str, Any] | None = None,
        state: str | None = None,
    ) -> str:
        """Generates and returns the prepared login URL.

        Args:
            redirect_uri (Optional[str]): Overrides the `redirect_uri` specified on this instance.
            params (Optional[dict[str, Any]]): Additional query parameters to add to the login request.
            state (Optional[str]): The state parameter for the OAuth 2.0 authorization request.

        Raises:
            ValueError: If `redirect_uri` is not provided either at construction or request time.

        Returns:
            str: The prepared login URL.
        """
        params = params or {}
        redirect_uri = redirect_uri or self.redirect_uri
        if redirect_uri is None:
            raise ValueError("redirect_uri must be provided, either at construction or request time")
        if self.uses_pkce and not all((self._pkce_code_verifier, self._pkce_code_challenge)):
            warnings.warn(
                f"{self.__class__.__name__!r} uses PKCE and no code was generated yet. "
                "Use SSO class as a context manager to get rid of this warning and possible errors."
            )
        if self.requires_state and not state:
            if self._generated_state is None:
                warnings.warn(
                    f"{self.__class__.__name__!r} requires state in the request but none was provided nor "
                    "generated automatically. Use SSO as a context manager. The login process will most probably fail."
                )
            state = self._generated_state
        request_uri = self.oauth_client.prepare_request_uri(
            await self.authorization_endpoint,
            redirect_uri=redirect_uri,
            state=state,
            scope=self._scope,
            code_challenge=self._pkce_code_challenge,
            code_challenge_method=self._pkce_challenge_method,
            **params,
        )
        return request_uri

    async def get_login_redirect(
        self,
        *,
        redirect_uri: str | None = None,
        params: dict[str, Any] | None = None,
        state: str | None = None,
    ) -> RedirectResponse:
        """Constructs and returns a redirect response to the login page of OAuth SSO provider.

        Args:
            redirect_uri (Optional[str]): Overrides the `redirect_uri` specified on this instance.
            params (Optional[dict[str, Any]]): Additional query parameters to add to the login request.
            state (Optional[str]): The state parameter for the OAuth 2.0 authorization request.

        Returns:
            RedirectResponse: A Starlette response directing to the login page of the OAuth SSO provider.
        """
        if self.requires_state and not state:
            state = self._generated_state
        login_uri = await self.get_login_url(redirect_uri=redirect_uri, params=params, state=state)
        response = RedirectResponse(login_uri, 303)
        if self.uses_pkce:
            response.set_cookie("pkce_code_verifier", str(self._pkce_code_verifier))
        if state is not None:
            response.set_cookie("sso_state", state)
        return response

    @overload
    async def verify_and_process(
        self,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        convert_response: Literal[True] = True,
    ) -> OpenID | None: ...

    @overload
    async def verify_and_process(
        self,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        convert_response: Literal[False],
    ) -> dict[str, Any] | None: ...

    @requires_async_context
    async def verify_and_process(
        self,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        convert_response: Literal[True] | Literal[False] = True,
    ) -> OpenID | None | dict[str, Any] | None:
        """Processes the login given a FastAPI (Starlette) Request object. This should be used for the /callback path.

        Args:
            request (Request): FastAPI or Starlette request object.
            params (Optional[dict[str, Any]]): Additional query parameters to pass to the provider.
            headers (Optional[dict[str, Any]]): Additional headers to pass to the provider.
            redirect_uri (Optional[str]): Overrides the `redirect_uri` specified on this instance.
            convert_response (bool): If True, userinfo response is converted to OpenID object.

        Raises:
            SSOLoginError: If the 'code' parameter is not found in the callback request.

        Returns:
            Optional[OpenID]: User information as OpenID instance (if convert_response == True)
            Optional[dict[str, Any]]: The original JSON response from the API.
        """
        headers = headers or {}
        callback_params: dict[str, Any] = dict(request.query_params)

        request_method = str(getattr(request, "method", "GET")).upper()
        if "code" not in callback_params and request_method == "POST" and hasattr(request, "form"):
            callback_params = dict(await request.form())

        code = callback_params.get("code")
        if code is None:
            param_count = len(callback_params)
            has_state_param = "state" in callback_params
            logger.debug(
                "Callback request missing code parameter (param_count=%d, has_state_param=%s).",
                param_count,
                has_state_param,
            )
            raise SSOLoginError(400, "'code' parameter was not found in callback request")
        self._state = callback_params.get("state")
        if self._state is None and self.requires_state:
            raise SSOLoginError(400, "'state' parameter was not found in callback request")
        if self._state is not None:
            state_data = await self._state_backend.verify_and_delete_state(self._state)
            state_valid_via_backend = state_data is not None
            sso_state = request.cookies.get("sso_state")
            if self.requires_state and not state_valid_via_backend:
                if sso_state is None:
                    raise SSOLoginError(401, "State not found in backend and cookie missing")
                if sso_state != self._state:
                    raise SSOLoginError(401, "Invalid state")
            elif not self.requires_state and sso_state is not None and sso_state != self._state:
                raise SSOLoginError(401, "Invalid state")
        pkce_code_verifier: str | None = None
        if self.uses_pkce:
            pkce_code_verifier = request.cookies.get("pkce_code_verifier")
            if pkce_code_verifier is None:
                warnings.warn(
                    "PKCE code verifier was not found in the request Cookie. This will probably lead to a login error."
                )
        return await self.process_login(
            code,
            request,
            params=params,
            additional_headers=headers,
            redirect_uri=redirect_uri,
            pkce_code_verifier=pkce_code_verifier,
            convert_response=convert_response,
        )

    def __enter__(self) -> "SSOBase":
        warnings.warn(
            "SSO Providers are supposed to be used in async context, please change 'with provider' to "
            "'async with provider'. See https://github.com/tomasvotava/fastapi-sso/issues/186 for more information.",
            DeprecationWarning,
            stacklevel=1,
        )
        self._oauth_client = None
        self._refresh_token = None
        self._id_token = None
        self._state = None
        if self.requires_state:
            self._generated_state = generate_random_state()
        if self.uses_pkce:
            self._pkce_code_verifier, self._pkce_code_challenge = get_pkce_challenge_pair(self._pkce_challenge_length)
        return self

    async def __aenter__(self) -> "SSOBase":
        await self._login_lock.acquire()
        self._in_stack = True
        self._oauth_client = None
        self._refresh_token = None
        self._id_token = None
        self._state = None
        if self.requires_state:
            self._generated_state = generate_random_state()
            await self._state_backend.store_state(self._generated_state)
        if self.uses_pkce:
            self._pkce_code_verifier, self._pkce_code_challenge = get_pkce_challenge_pair(self._pkce_challenge_length)
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        self._in_stack = False
        self._login_lock.release()

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc_val: BaseException | None,
        _exc_tb: TracebackType | None,
    ) -> None:
        return None

    @property
    def _extra_query_params(self) -> dict:
        return {}

    @overload
    async def process_login(
        self,
        code: str,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        additional_headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        pkce_code_verifier: str | None = None,
        convert_response: Literal[True] = True,
    ) -> OpenID | None: ...

    @overload
    async def process_login(
        self,
        code: str,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        additional_headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        pkce_code_verifier: str | None = None,
        convert_response: Literal[False],
    ) -> dict[str, Any] | None: ...

    @requires_async_context
    async def process_login(
        self,
        code: str,
        request: Request,
        *,
        params: dict[str, Any] | None = None,
        additional_headers: dict[str, Any] | None = None,
        redirect_uri: str | None = None,
        pkce_code_verifier: str | None = None,
        convert_response: Literal[True] | Literal[False] = True,
    ) -> OpenID | None | dict[str, Any] | None:
        """Processes login from the callback endpoint to verify the user and request user info endpoint.
        It's a lower-level method, typically, you should use `verify_and_process` instead.

        Args:
            code (str): The authorization code.
            request (Request): FastAPI or Starlette request object.
            params (Optional[dict[str, Any]]): Additional query parameters to pass to the provider.
            additional_headers (Optional[dict[str, Any]]): Additional headers to be added to all requests.
            redirect_uri (Optional[str]): Overrides the `redirect_uri` specified on this instance.
            pkce_code_verifier (Optional[str]): A PKCE code verifier sent to the server to verify the login request.
            convert_response (bool): If True, userinfo response is converted to OpenID object.

        Raises:
            ReusedOauthClientWarning: If the SSO object is reused, which is not safe and caused security issues.

        Returns:
            Optional[OpenID]: User information in OpenID format if the login was successful (convert_response == True).
            Optional[dict[str, Any]]: Original userinfo API endpoint response.
        """
        if self._oauth_client is not None:  # pragma: no cover
            self._oauth_client = None
            self._refresh_token = None
            self._id_token = None
            warnings.warn(
                (
                    "Reusing the SSO object is not safe and caused a security issue in previous versions."
                    "To make sure you don't see this warning, please use the SSO object as a context manager."
                ),
                ReusedOauthClientWarning,
            )
        params = params or {}
        params.update(self._extra_query_params)
        additional_headers = additional_headers or {}
        additional_headers.update(self.additional_headers or {})

        url = request.url

        if not self.allow_insecure_http and url.scheme != "https":
            current_url = str(url).replace("http://", "https://")
        else:
            current_url = str(url)

        current_path = f"{url.scheme}://{url.netloc}{url.path}"
        parsed_current_url = urlsplit(current_url)
        has_code_in_query = "code" in parse_qs(parsed_current_url.query)
        authorization_response: str | None = current_url if has_code_in_query else None

        if pkce_code_verifier:
            params.update({"code_verifier": pkce_code_verifier})

        token_url, headers, body = self.oauth_client.prepare_token_request(
            await self.token_endpoint,
            authorization_response=authorization_response,
            redirect_url=redirect_uri or self.redirect_uri or current_path,
            code=code,
            **params,
        )  # type: ignore

        if token_url is None:  # pragma: no cover
            return None

        headers.update(additional_headers)

        auth: httpx.BasicAuth | None = None
        if self.use_basic_auth:
            auth = httpx.BasicAuth(self.client_id, self.client_secret)

        async with httpx.AsyncClient() as session:
            if auth is None:
                response = await session.post(token_url, headers=headers, content=body)
            else:
                response = await session.post(token_url, headers=headers, content=body, auth=auth)
            content = response.json()
            self._refresh_token = content.get("refresh_token")
            self._id_token = content.get("id_token")
            self.oauth_client.parse_request_body_response(json.dumps(content))

            uri, headers, _ = self.oauth_client.add_token(await self.userinfo_endpoint)
            headers.update(additional_headers)
            session.headers.update(headers)
            response = await session.get(uri)
            content = response.json()
            if convert_response:
                if self.use_id_token_for_user_info:
                    if not self._id_token:
                        raise SSOLoginError(401, f"Provider {self.provider!r} did not return id token.")
                    openid = await self.openid_from_token(_decode_id_token(self._id_token), session)
                else:
                    openid = await self.openid_from_response(content, session)
                openid.refresh_token = self._refresh_token
                if openid.id and self._refresh_token:
                    await self._state_backend.store_session(openid.id, self._refresh_token)
                return openid
            return content

    @requires_async_context
    async def refresh_access_token(self, user_id: str, refresh_token: str) -> OpenID:
        """Refresh an access token using a refresh token.

        Args:
            user_id: The unique user identifier (must match the stored session).
            refresh_token: The refresh token to use for getting a new access token.

        Raises:
            InvalidRefreshTokenError: If the refresh token doesn't match the one
                stored in the backend for this user, or if the refresh token is
                expired/revoked (invalid_grant).
            SSOLoginError: If the refresh request fails for other reasons.

        Returns:
            OpenID: User information with the new refresh_token and access token.
        """
        token_valid = await self._state_backend.verify_refresh_token(user_id, refresh_token)
        if not token_valid:
            await self._state_backend.delete_session(user_id)
            raise InvalidRefreshTokenError(401, "Invalid refresh token")

        token_url = await self.token_endpoint
        if token_url is None:
            raise SSOLoginError(500, "Token endpoint not available")

        body = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }

        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self.additional_headers:
            headers.update(self.additional_headers)

        auth: httpx.BasicAuth | None = None
        if self.use_basic_auth:
            auth = httpx.BasicAuth(self.client_id, self.client_secret)

        async with httpx.AsyncClient() as session:
            if auth is None:
                response = await session.post(token_url, headers=headers, data=body)
            else:
                response = await session.post(token_url, headers=headers, data=body, auth=auth)

            content = response.json()

            if response.status_code != 200:
                error = content.get("error")
                if error == "invalid_grant":
                    await self._state_backend.delete_session(user_id)
                    raise InvalidRefreshTokenError(401, "Refresh token expired or revoked")
                raise SSOLoginError(response.status_code, content.get("error_description", "Token refresh failed"))

            new_refresh_token = content.get("refresh_token") or refresh_token
            new_id_token = content.get("id_token")

            self._refresh_token = new_refresh_token
            self._id_token = new_id_token

            self.oauth_client.parse_request_body_response(json.dumps(content))

            if new_refresh_token and new_refresh_token != refresh_token:
                await self._state_backend.store_session(user_id, new_refresh_token)

            uri, userinfo_headers, _ = self.oauth_client.add_token(await self.userinfo_endpoint)
            userinfo_headers.update(self.additional_headers or {})
            session.headers.update(userinfo_headers)
            userinfo_response = await session.get(uri)
            userinfo_content = userinfo_response.json()

            if self.use_id_token_for_user_info:
                if not self._id_token:
                    raise SSOLoginError(401, f"Provider {self.provider!r} did not return id token.")
                openid = await self.openid_from_token(_decode_id_token(self._id_token), session)
            else:
                openid = await self.openid_from_response(userinfo_content, session)

            openid.refresh_token = new_refresh_token
            if openid.id is None:
                openid.id = user_id

            return openid
