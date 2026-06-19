"""Line SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class LineSSO(SSOBase):
    """Class providing login via Line OAuth."""

    provider = "line"
    base_url = "https://api.line.me/oauth2/v2.1"
    scope: ClassVar = ["email", "profile", "openid"]
    userinfo_mapping: ClassVar = {
        "id": "sub",
        "email": "email",
        "display_name": "name",
        "picture": "picture",
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://access.line.me/oauth2/v2.1/authorize",
            "token_endpoint": f"{self.base_url}/token",
            "userinfo_endpoint": f"{self.base_url}/userinfo",
        }
