"""Time-windowed HITL bypass policy (sudo-style cache + scheduled windows).

Fail-closed by default: nothing is bypassed unless an explicit window or an
active unlock cache matches the request scope, actor and action.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .contract import ApprovalError, ApprovalRequest


def _parse_time(value: str) -> tuple[int, int]:
    parts = value.split(":")
    if len(parts) != 2:
        raise ApprovalError(f"invalid time: {value}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ApprovalError(f"invalid time: {value}")
    return hour, minute


def _parse_instant(value: str | float | int) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError as exc:
        raise ApprovalError(f"invalid instant: {text}") from exc


def _matches(spec: Any, value: str) -> bool:
    if spec in (None, "*", [], ""):
        return True
    if isinstance(spec, list):
        return value in [str(x) for x in spec]
    return str(spec) == value


@dataclass
class UnlockWindow:
    id: str
    start: str
    end: str
    actor: Any = "*"
    action: Any = "*"
    scope: Any = "*"
    days: list[int] = field(default_factory=list)
    enabled: bool = True

    def contains(self, now: float) -> bool:
        """Return True when `now` falls inside this one-off or recurring window."""
        s_text, e_text = str(self.start).strip(), str(self.end).strip()
        if ":" in s_text and ":" in e_text and len(s_text) <= 5 and len(e_text) <= 5:
            # Daily HH:MM window; supports overnight windows (e.g. 22:00 -> 07:00).
            local = dt.datetime.fromtimestamp(now)
            sh, sm = _parse_time(s_text)
            eh, em = _parse_time(e_text)
            if self.days and local.weekday() not in self.days:
                return False
            minutes = local.hour * 60 + local.minute
            s, e = sh * 60 + sm, eh * 60 + em
            return (s <= minutes < e) if s < e else (minutes >= s or minutes < e)
        start, end = _parse_instant(s_text), _parse_instant(e_text)
        return start <= now <= end

    def covers(self, request: ApprovalRequest) -> bool:
        return (
            _matches(self.actor, request.actor)
            and _matches(self.action, request.action)
            and _matches(self.scope, request.service)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "start": self.start,
            "end": self.end,
            "actor": self.actor,
            "action": self.action,
            "scope": self.scope,
            "days": self.days,
            "enabled": self.enabled,
        }


@dataclass
class AuthPolicy:
    sudo_cache_sec: float = 0.0
    max_unlock_sec: float = 3600.0
    windows: list[UnlockWindow] = field(default_factory=list)
    explicit_lock: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuthPolicy":
        cache = float(data.get("sudo_cache_sec", 0))
        max_unlock = float(data.get("max_unlock_sec", 3600))
        if cache < 0 or max_unlock < 0:
            raise ApprovalError("sudo_cache_sec and max_unlock_sec must be >= 0")
        windows = []
        for raw in data.get("windows", []):
            windows.append(
                UnlockWindow(
                    id=str(raw["id"]),
                    start=str(raw["start"]),
                    end=str(raw["end"]),
                    actor=raw.get("actor", "*"),
                    action=raw.get("action", "*"),
                    scope=raw.get("scope", "*"),
                    days=[int(d) for d in raw.get("days", [])],
                    enabled=bool(raw.get("enabled", True)),
                )
            )
        # Validate window bounds eagerly.
        for w in windows:
            w.contains(0.0)
        return cls(
            sudo_cache_sec=cache,
            max_unlock_sec=max_unlock,
            windows=windows,
            explicit_lock=bool(data.get("explicit_lock", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "sudo_cache_sec": self.sudo_cache_sec,
            "max_unlock_sec": self.max_unlock_sec,
            "windows": [w.to_dict() for w in self.windows],
            "explicit_lock": self.explicit_lock,
        }

    def evaluate(
        self,
        request: ApprovalRequest,
        now: float,
        cache_since: float | None = None,
        cache_actor: str | None = None,
        explicit_lock: bool | None = None,
        cache_ttl_sec: float | None = None,
    ) -> tuple[bool, str]:
        """Return (bypass, reason). Never bypasses when explicitly locked."""
        locked = self.explicit_lock if explicit_lock is None else explicit_lock
        if locked:
            return False, "explicit_lock"
        ttl = self.sudo_cache_sec if cache_ttl_sec is None else cache_ttl_sec
        if (
            ttl > 0
            and cache_since is not None
            and (cache_actor in (None, "*") or cache_actor == request.actor)
            and 0 <= now - cache_since <= ttl
        ):
            return True, "sudo_cache"
        for window in self.windows:
            if window.enabled and window.covers(request) and window.contains(now):
                return True, f"window:{window.id}"
        return False, "require_hitl"
