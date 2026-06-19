"""Gitlab SSO Oauth Helper class."""

from typing import TYPE_CHECKING, ClassVar, Literal, Optional
from urllib.parse import urljoin

import pydantic

from fastapi_sso.sso.base import DiscoveryDocument, OpenID, SSOBase
from fastapi_sso.state import StateBackend

if TYPE_CHECKING:
    import httpx  # pragma: no cover


class GitlabSSO(SSOBase):
    """Class providing login via Gitlab SSO."""

    provider = "gitlab"
    scope: ClassVar = ["read_user", "openid", "profile"]
    additional_headers: ClassVar = {"accept": "application/json"}
    base_endpoint_url = "https://gitlab.com"
    userinfo_mapping: ClassVar = {
        "id": lambda r: str(r.get("id")),
        "email": "email",
        "display_name": "username",
        "picture": "avatar_url",
    }

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        redirect_uri: pydantic.AnyHttpUrl | str | None = None,
        allow_insecure_http: bool = False,
        use_state: bool = False,  # TODO: Remove use_state argument
        scope: list[str] | None = None,
        base_endpoint_url: str | None = None,
        state_backend: StateBackend | None = None,
        environment: Literal["dev", "prod"] = "dev",
    ) -> None:
        super().__init__(
            client_id,
            client_secret,
            redirect_uri,
            allow_insecure_http,
            use_state,  # TODO: Remove use_state argument
            scope,
            state_backend=state_backend,
            environment=environment,
        )
        self.base_endpoint_url = base_endpoint_url or self.base_endpoint_url

    async def get_discovery_document(self) -> DiscoveryDocument:
        """Override the discovery document method to return Yandex OAuth endpoints."""
        return {
            "authorization_endpoint": urljoin(self.base_endpoint_url, "/oauth/authorize"),
            "token_endpoint": urljoin(self.base_endpoint_url, "/oauth/token"),
            "userinfo_endpoint": urljoin(self.base_endpoint_url, "/api/v4/user"),
        }

    def _parse_name(self, full_name: str | None) -> tuple[str | None, str | None]:
        """Parses the full name from Gitlab into the first and last name."""
        if not full_name or not isinstance(full_name, str):
            return None, None

        name_parts = full_name.split()

        if len(name_parts) == 1:
            return name_parts[0], None

        first_name = name_parts[0]
        last_name = " ".join(name_parts[1:])
        return first_name, last_name

    async def openid_from_response(self, response: dict, session: Optional["httpx.AsyncClient"] = None) -> OpenID:
        """Converts Gitlab user info response to OpenID object."""
        openid = self._normalize_userinfo_response(response)
        first_name, last_name = self._parse_name(response.get("name"))
        openid.first_name = first_name
        openid.last_name = last_name
        return openid
