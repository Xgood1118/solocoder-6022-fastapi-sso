"""Tidal SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class TidalSSO(SSOBase):
    """Class providing login via Tidal OAuth."""

    provider = "tidal"
    scope: ClassVar = ["user.read"]
    uses_pkce = True
    userinfo_mapping: ClassVar = {
        "id": lambda r: r["data"]["id"],
        "display_name": lambda r: r["data"]["attributes"]["username"],
        "email": lambda r: r["data"]["attributes"]["email"],
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://login.tidal.com/authorize",
            "token_endpoint": "https://auth.tidal.com/v1/oauth2/token",
            "userinfo_endpoint": "https://openapi.tidal.com/v2/users/me",
        }
