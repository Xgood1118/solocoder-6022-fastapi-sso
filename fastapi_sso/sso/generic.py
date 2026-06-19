"""A generic OAuth client that can be used to quickly create support for any OAuth provider
with close to no code.
"""

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Optional

from fastapi_sso.sso.base import DiscoveryDocument, OpenID, SSOBase

if TYPE_CHECKING:
    import httpx  # pragma: no cover

logger = logging.getLogger(__name__)


def create_provider(
    *,
    name: str = "generic",
    default_scope: list[str] | None = None,
    discovery_document: DiscoveryDocument | Callable[[SSOBase], DiscoveryDocument],
    response_convertor: Callable[[dict[str, Any], Optional["httpx.AsyncClient"]], OpenID] | None = None,
    userinfo_mapping: dict[str, str | Callable[[dict], Any]] | None = None,
    email_verified_field: str | None = None,
) -> type[SSOBase]:
    """A factory to create a generic OAuth client usable with almost any OAuth provider.
    Returns a class.

    Args:
        name: Name of the provider
        default_scope: default list of scopes (can be overriden in constructor)
        discovery_document: a dictionary containing discovery document or a callable returning it
        response_convertor: a callable that will receive JSON response from the userinfo endpoint
            and should return OpenID object (deprecated in favor of userinfo_mapping)
        userinfo_mapping: a dict mapping OpenID field names to JSON field names (or callables
            that extract the value from the response dict). Uses the normalization middle layer.
        email_verified_field: name of the field in the response that indicates email verification
            status. If set, the normalization layer will check this and mark OpenID as unverified
            when the field is falsy.

    Example:
        ```python
        from fastapi_sso.sso.generic import create_provider

        discovery = {
            "authorization_endpoint": "http://localhost:9090/auth",
            "token_endpoint": "http://localhost:9090/token",
            "userinfo_endpoint": "http://localhost:9090/me",
        }

        SSOProvider = create_provider(name="oidc", discovery_document=discovery)
        sso = SSOProvider(
            client_id="test",
            client_secret="secret",
            redirect_uri="http://localhost:8080/callback",
            allow_insecure_http=True
            )
        ```

    """

    _userinfo_mapping = userinfo_mapping
    _email_verified_field = email_verified_field

    class GenericSSOProvider(SSOBase):
        """SSO Provider Template."""

        provider = name
        scope = default_scope or ["openid"]

        async def get_discovery_document(self) -> DiscoveryDocument:
            """Get document containing handy urls."""
            if callable(discovery_document):
                return discovery_document(self)
            return discovery_document

        async def openid_from_response(self, response: dict, session: Optional["httpx.AsyncClient"] = None) -> OpenID:
            if _userinfo_mapping:
                return self._normalize_userinfo_response(response)
            if not response_convertor:
                logger.warning("No response convertor was provided, returned OpenID will always be empty")
                return OpenID(
                    provider=self.provider,
                )
            return response_convertor(response, session)

    if _userinfo_mapping is not None:
        GenericSSOProvider.userinfo_mapping = _userinfo_mapping
    if _email_verified_field is not None:
        GenericSSOProvider.email_verified_field = _email_verified_field

    return GenericSSOProvider
