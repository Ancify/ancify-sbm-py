from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class AuthContext:
    user_id: Optional[str] = None
    roles: list[str] = field(default_factory=list)
    scope: Optional[str] = None
    session_data: Any = None
    success: bool = False
    is_connection_allowed: bool = False

    @classmethod
    def failed(cls) -> "AuthContext":
        return cls()

    @classmethod
    def succeeded(
        cls,
        user_id: str,
        roles: Optional[list[str]] = None,
        scope: Optional[str] = None,
        session_data: Any = None,
    ) -> "AuthContext":
        return cls(
            user_id=user_id,
            roles=list(roles) if roles else [],
            scope=scope,
            session_data=session_data,
            success=True,
            is_connection_allowed=True,
        )
