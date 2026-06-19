"""Seznam SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase

# https://vyvojari.seznam.cz/oauth/doc


class SeznamSSO(SSOBase):
    """Class providing login via Seznam OAuth."""

    provider = "seznam"
    base_url = "https://login.szn.cz/api/v1"
    scope: ClassVar = ["identity", "avatar"]  # + ["contact-phone", "adulthood", "birthday", "gender"]
    userinfo_mapping: ClassVar = {
        "id": "oauth_user_id",
        "email": "email",
        "first_name": "firstname",
        "last_name": "lastname",
        "display_name": "accountDisplayName",
        "picture": "avatar_url",
    }

    @property
    def _extra_query_params(self) -> dict:
        return {"client_secret": self.client_secret}

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": f"{self.base_url}/oauth/auth",
            "token_endpoint": f"{self.base_url}/oauth/token",
            "userinfo_endpoint": f"{self.base_url}/user",
        }
