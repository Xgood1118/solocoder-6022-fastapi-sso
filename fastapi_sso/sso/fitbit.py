"""Fitbit OAuth Login Helper."""

from typing import TYPE_CHECKING, ClassVar, Optional

from fastapi_sso.sso.base import DiscoveryDocument, OpenID, SSOBase, SSOLoginError

if TYPE_CHECKING:
    import httpx  # pragma: no cover


class FitbitSSO(SSOBase):
    """Class providing login via Fitbit OAuth."""

    provider = "fitbit"
    scope: ClassVar = ["profile"]
    userinfo_mapping: ClassVar = {
        "id": lambda r: r["user"]["encodedId"],
        "first_name": lambda r: r["user"]["fullName"],
        "display_name": lambda r: r["user"]["displayName"],
        "picture": lambda r: r["user"]["avatar"],
    }

    async def openid_from_response(self, response: dict, session: Optional["httpx.AsyncClient"] = None) -> OpenID:
        """Return OpenID from user information provided by Google."""
        info = response.get("user")
        if not info:
            raise SSOLoginError(401, "Failed to process login via Fitbit")
        return self._normalize_userinfo_response(response)

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://www.fitbit.com/oauth2/authorize?response_type=code",
            "token_endpoint": "https://api.fitbit.com/oauth2/token",
            "userinfo_endpoint": "https://api.fitbit.com/1/user/-/profile.json",
        }
