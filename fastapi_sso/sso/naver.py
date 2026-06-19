"""Naver SSO Oauth Helper class."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class NaverSSO(SSOBase):
    """Class providing login using Naver OAuth."""

    provider = "naver"
    scope: ClassVar[list[str]] = []
    additional_headers: ClassVar = {"accept": "application/json"}
    userinfo_mapping: ClassVar = {
        "id": lambda r: r["response"]["id"],
        "email": lambda r: r["response"].get("email"),
        "display_name": lambda r: r["response"].get("nickname"),
        "picture": lambda r: r["response"].get("profile_image"),
    }

    @property
    def _extra_query_params(self) -> dict:
        return {"client_secret": self.client_secret}

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": "https://nid.naver.com/oauth2.0/authorize",
            "token_endpoint": "https://nid.naver.com/oauth2.0/token",
            "userinfo_endpoint": "https://openapi.naver.com/v1/nid/me",
        }
