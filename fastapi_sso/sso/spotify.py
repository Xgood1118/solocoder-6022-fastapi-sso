"""Spotify SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class SpotifySSO(SSOBase):
    """Class providing login via Spotify OAuth."""

    provider = "spotify"
    scope: ClassVar = ["user-read-private", "user-read-email"]
    userinfo_mapping: ClassVar = {
        "id": "id",
        "email": "email",
        "display_name": "display_name",
        "picture": lambda r: r["images"][0]["url"] if r.get("images", []) else None,
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Get document containing handy urls."""
        return {
            "authorization_endpoint": "https://accounts.spotify.com/authorize",
            "token_endpoint": "https://accounts.spotify.com/api/token",
            "userinfo_endpoint": "https://api.spotify.com/v1/me",
        }
