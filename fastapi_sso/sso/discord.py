"""Discord SSO Oauth Helper class"""

from typing import ClassVar, Literal

import pydantic

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase
from fastapi_sso.state import StateBackend


class DiscordSSO(SSOBase):
    """Class providing login using Discord OAuth"""

    provider = "discord"
    scope: ClassVar = ["identify", "email", "openid"]
    userinfo_mapping: ClassVar = {
        "id": "id",
        "email": "email",
        "display_name": "global_name",
        "first_name": "username",
        "picture": lambda r: (
            f"https://cdn.discordapp.com/avatars/{r['id']}/{r['avatar']}.png"
            if r.get("id") and r.get("avatar")
            else None
        ),
    }

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: pydantic.AnyHttpUrl | str | None = None,
        allow_insecure_http: bool = False,
        scope: list[str] | None = None,
        state_backend: StateBackend | None = None,
        environment: Literal["dev", "prod"] = "dev",
    ):
        super().__init__(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            allow_insecure_http=allow_insecure_http,
            scope=scope,
            state_backend=state_backend,
            environment=environment,
        )

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": "https://discord.com/oauth2/authorize",
            "token_endpoint": "https://discord.com/api/oauth2/token",
            "userinfo_endpoint": "https://discord.com/api/users/@me",
        }
