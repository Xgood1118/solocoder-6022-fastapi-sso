"""Twitter (X) SSO Oauth Helper class."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class TwitterSSO(SSOBase):
    """Class providing login via Twitter SSO."""

    provider = "twitter"
    scope: ClassVar = ["users.read", "tweet.read"]
    uses_pkce = True
    requires_state = True
    userinfo_mapping: ClassVar = {
        "id": lambda r: str(r["data"]["id"]),
        "display_name": lambda r: r["data"]["username"],
        "first_name": lambda r: r["data"]["name"].split(" ")[0] if r["data"].get("name") else None,
        "last_name": lambda r: (
            " ".join(r["data"]["name"].split(" ")[1:])
            if r["data"].get("name") and len(r["data"]["name"].split(" ")) > 1
            else None
        ),
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": "https://twitter.com/i/oauth2/authorize",
            "token_endpoint": "https://api.twitter.com/2/oauth2/token",
            "userinfo_endpoint": "https://api.twitter.com/2/users/me",
        }
