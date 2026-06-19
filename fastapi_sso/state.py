"""Helper functions to generate state param and state storage backends."""

import abc
import base64
import os
from typing import Any


def generate_random_state(length: int = 64) -> str:
    """Generate a url-safe string to use as a state."""
    bytes_length = int(length * 3 / 4)
    return base64.urlsafe_b64encode(os.urandom(bytes_length)).decode("utf-8")


class StateBackend(abc.ABC):
    """Abstract base class for server-side state and session storage backends."""

    @abc.abstractmethod
    async def store_state(self, state: str, data: dict[str, Any] | None = None) -> None:
        """Store a state parameter with optional associated data.

        Args:
            state: The state string to store.
            data: Optional additional data to associate with the state.
        """

    @abc.abstractmethod
    async def verify_and_delete_state(self, state: str) -> dict[str, Any] | None:
        """Verify a state exists, delete it, and return associated data.

        This is a consume-on-read operation. If the state is found, it is
        immediately deleted to prevent replay attacks.

        Args:
            state: The state string to verify.

        Returns:
            The associated data dict if the state was found and valid, None otherwise.
        """

    @abc.abstractmethod
    async def store_session(self, user_id: str, refresh_token: str) -> None:
        """Store a user session binding a user ID to a refresh token.

        Args:
            user_id: The unique user identifier.
            refresh_token: The refresh token associated with this user.
        """

    @abc.abstractmethod
    async def verify_refresh_token(self, user_id: str, refresh_token: str) -> bool:
        """Verify that a refresh token matches the one stored for a user.

        Args:
            user_id: The unique user identifier.
            refresh_token: The refresh token to verify.

        Returns:
            True if the refresh token matches, False otherwise.
        """

    @abc.abstractmethod
    async def delete_session(self, user_id: str) -> None:
        """Delete a user session (e.g., when refresh token is revoked).

        Args:
            user_id: The unique user identifier whose session should be deleted.
        """


class InMemoryStateBackend(StateBackend):
    """In-memory implementation of StateBackend.

    Warning:
        This backend is intended for development use only. It does not
        persist data across restarts and is not suitable for production
        or multi-worker deployments.
    """

    def __init__(self) -> None:
        self._states: dict[str, dict[str, Any] | None] = {}
        self._sessions: dict[str, str] = {}

    async def store_state(self, state: str, data: dict[str, Any] | None = None) -> None:
        self._states[state] = data

    async def verify_and_delete_state(self, state: str) -> dict[str, Any] | None:
        if state not in self._states:
            return None
        data = self._states.pop(state)
        return data

    async def store_session(self, user_id: str, refresh_token: str) -> None:
        self._sessions[user_id] = refresh_token

    async def verify_refresh_token(self, user_id: str, refresh_token: str) -> bool:
        stored = self._sessions.get(user_id)
        return stored is not None and stored == refresh_token

    async def delete_session(self, user_id: str) -> None:
        self._sessions.pop(user_id, None)
