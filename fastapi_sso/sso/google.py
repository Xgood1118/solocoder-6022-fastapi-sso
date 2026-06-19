"""Google SSO Login Helper."""

from typing import ClassVar

import httpx

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class GoogleSSO(SSOBase):
    """Class providing login via Google OAuth."""

    discovery_url = "https://accounts.google.com/.well-known/openid-configuration"
    provider = "google"
    scope: ClassVar = ["openid", "email", "profile"]
    email_verified_field: ClassVar[str] = "email_verified"
    userinfo_mapping: ClassVar = {
        "id": "sub",
        "email": "email",
        "first_name": "given_name",
        "last_name": "family_name",
        "display_name": "name",
        "picture": "picture",
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        async with httpx.AsyncClient() as session:
            response = await session.get(self.discovery_url)
            content = response.json()
            return content
