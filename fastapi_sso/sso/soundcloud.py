"""Soundcloud SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class SoundcloudSSO(SSOBase):
    """Class providing login via Soundcloud OAuth."""

    provider = "soundcloud"
    scope: ClassVar = ["openid"]
    userinfo_mapping: ClassVar = {
        "id": lambda r: str(r.get("id")),
        "first_name": "first_name",
        "last_name": "last_name",
        "display_name": "username",
        "picture": "avatar_url",
    }

    @property
    def _extra_query_params(self) -> dict:
        return {"client_secret": self.client_secret}

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://secure.soundcloud.com/authorize",
            "token_endpoint": "https://secure.soundcloud.com/oauth/token",
            "userinfo_endpoint": "https://api.soundcloud.com/me",
        }
