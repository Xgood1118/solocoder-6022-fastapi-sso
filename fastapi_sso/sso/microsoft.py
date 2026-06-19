"""Microsoft SSO Oauth Helper class."""

from typing import ClassVar, Literal

import pydantic

from fastapi_sso.sso.base import DiscoveryDocument, SSOBase
from fastapi_sso.state import StateBackend


class MicrosoftSSO(SSOBase):
    """Class providing login using Microsoft OAuth."""

    provider = "microsoft"
    scope: ClassVar = ["openid", "User.Read", "email"]
    version = "v1.0"
    tenant: str = "common"
    userinfo_mapping: ClassVar = {
        "id": "id",
        "email": "mail",
        "display_name": "displayName",
        "first_name": "givenName",
        "last_name": "surname",
    }

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: pydantic.AnyHttpUrl | str | None = None,
        allow_insecure_http: bool = False,
        use_state: bool = False,  # TODO: Remove use_state argument
        scope: list[str] | None = None,
        tenant: str | None = None,
        state_backend: StateBackend | None = None,
        environment: Literal["dev", "prod"] = "dev",
    ):
        super().__init__(
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
            allow_insecure_http=allow_insecure_http,
            use_state=use_state,  # TODO: Remove use_state argument
            scope=scope,
            state_backend=state_backend,
            environment=environment,
        )
        self.tenant = tenant or self.tenant

    async def get_discovery_document(self) -> DiscoveryDocument:
        return {
            "authorization_endpoint": f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/authorize",
            "token_endpoint": f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token",
            "userinfo_endpoint": f"https://graph.microsoft.com/{self.version}/me",
        }
