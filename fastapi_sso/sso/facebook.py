"""Facebook SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class FacebookSSO(SSOBase):
    """Class providing login via Facebook OAuth."""

    provider = "facebook"
    base_url = "https://graph.facebook.com/v19.0"
    scope: ClassVar = ["email"]
    userinfo_mapping: ClassVar = {
        "id": "id",
        "email": "email",
        "first_name": "first_name",
        "last_name": "last_name",
        "display_name": "name",
        "picture": lambda r: r.get("picture", {}).get("data", {}).get("url"),
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://www.facebook.com/v9.0/dialog/oauth",
            "token_endpoint": f"{self.base_url}/oauth/access_token",
            "userinfo_endpoint": f"{self.base_url}/me?fields=id,name,email,first_name,last_name,picture",
        }
