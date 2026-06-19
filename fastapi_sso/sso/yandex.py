"""Yandex SSO Login Helper."""

from typing import ClassVar

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase


class YandexSSO(SSOBase):
    """Class providing login using Yandex OAuth."""

    provider = "yandex"
    scope: ClassVar = ["login:email", "login:info", "login:avatar"]
    avatar_url = "https://avatars.yandex.net/get-yapic"
    userinfo_mapping: ClassVar = {
        "id": "id",
        "email": "default_email",
        "display_name": "display_name",
        "first_name": "first_name",
        "last_name": "last_name",
        "picture": lambda r: (
            f"https://avatars.yandex.net/get-yapic/{r['default_avatar_id']}/islands-200"
            if r.get("default_avatar_id")
            else None
        ),
    }

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Override the discovery document method to return Yandex OAuth endpoints."""
        return {
            "authorization_endpoint": "https://oauth.yandex.ru/authorize",
            "token_endpoint": "https://oauth.yandex.ru/token",
            "userinfo_endpoint": "https://login.yandex.ru/info",
        }
