from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class DiscordToken:
    source: str
    token: str
    user_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CookieRow:
    browser: str
    profile: str
    host: str
    name: str
    value: str
    path: str
    expires_utc: int
    is_secure: int
    is_httponly: int
    same_site: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["metadata"] = dict(self.metadata)
        return data


@dataclass(slots=True)
class RunStats:
    started_at: str
    elapsed_seconds: float
    tokens: int
    cookies: int
    browsers_scanned: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
