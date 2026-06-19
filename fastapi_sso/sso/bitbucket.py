"""BitBucket SSO Oauth Helper class"""

from typing import TYPE_CHECKING, ClassVar, Literal, Optional

import pydantic

from fastapi_sso.sso.base import DiscoveryDocument, OpenID, SSOBase
from fastapi_sso.state import StateBackend

if TYPE_CHECKING:
    import httpx  # pragma: no cover


class BitbucketSSO(SSOBase):
    """Class providing login using BitBucket OAuth"""

    provider = "bitbucket"
    scope: ClassVar = ["account", "email"]
    version = "2.0"
    userinfo_mapping: ClassVar = {
        "id": lambda r: str(r.get("uuid")).strip("{}"),
        "display_name": "display_name",
        "first_name": "nickname",
        "picture": lambda r: r.get("links", {}).get("avatar", {}).get("href"),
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

    async def get_useremail(self, session: Optional["httpx.AsyncClient"] = None) -> dict:
        """Get user email"""
        if session is None:
            raise ValueError("Session is required to make HTTP requests")

        response = await session.get(f"https://api.bitbucket.org/{self.version}/user/emails")
        return response.json()

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": "https://bitbucket.org/site/oauth2/authorize",
            "token_endpoint": "https://bitbucket.org/site/oauth2/access_token",
            "userinfo_endpoint": f"https://api.bitbucket.org/{self.version}/user",
        }

    async def openid_from_response(self, response: dict, session: Optional["httpx.AsyncClient"] = None) -> OpenID:
        email = await self.get_useremail(session=session)
        openid = self._normalize_userinfo_response(response)
        openid.email = email["values"][0]["email"]
        return openid
