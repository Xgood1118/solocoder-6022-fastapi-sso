"""Kakao SSO Oauth Helper class."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class KakaoSSO(SSOBase):
    """Class providing login using Kakao OAuth."""

    provider = "kakao"
    scop: ClassVar = ["openid"]
    version = "v2"
    userinfo_mapping: ClassVar = {
        "display_name": lambda r: r["properties"]["nickname"],
    }

    @property
    def _extra_query_params(self) -> dict:
        return {"client_secret": self.client_secret}

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": "https://kauth.kakao.com/oauth/authorize",
            "token_endpoint": "https://kauth.kakao.com/oauth/token",
            "userinfo_endpoint": f"https://kapi.kakao.com/{self.version}/user/me",
        }
