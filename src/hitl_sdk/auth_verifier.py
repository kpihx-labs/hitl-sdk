"""Pluggable identity/tier proof for action-review systems (stdlib only).

Action review decides *what* may be bypassed, by whom and when; an
``AuthVerifier`` answers the orthogonal question *does the operator prove the
required identity tier right now?*. Nothing in this module knows about a
specific review queue, database or host identity.

Selection is via ``HITL_AUTH_VERIFIER=none|auth-core|http`` (default ``none``,
for headless/CI/prototype mode):

* ``none``       — ``NoneAuthVerifier``: no external dependency, always passes.
* ``auth-core``  — ``AuthCoreVerifier``: newline-delimited JSON over the
                   auth-core owner-only Unix socket (``AUTH_CORE_SOCKET``).
* ``http``       — ``HttpAuthVerifier``: generic HTTP POST to
                   ``HITL_AUTH_VERIFIER_URL`` for custom/remote providers.

Every non-``none`` verifier fails closed: denial, unavailability and protocol
errors all raise ``VerificationError``.
"""

from __future__ import annotations

import json
import math
import os
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from .contract import ApprovalError

DEFAULT_SOCKET = "/tmp/auth-core/daemon.sock"
DEFAULT_REQUEST_TIMEOUT = 120.0
DEFAULT_HTTP_TIMEOUT = 10.0
DEFAULT_UNLOCK_TIER = "critical"

KNOWN_TIERS = frozenset({"none", "relaxed", "standard", "critical"})
RISK_LEVELS = frozenset({"low", "medium", "high", "critical"})

# Declarative, overridable mapping from review risk to proof tier.
DEFAULT_RISK_TIERS: dict[str, str] = {
    "low": "none",
    "medium": "relaxed",
    "high": "standard",
    "critical": "critical",
}


class VerificationError(ApprovalError):
    """A proof was denied, unavailable or could not be checked (fail closed)."""

    def __init__(self, message: str, code: str = "auth_denied", http_status: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


@dataclass(frozen=True)
class VerificationContext:
    """Everything a verifier may need to decide whether a proof is sufficient."""

    operation: str = "decision"
    risk_level: str = "medium"
    required_tier: str | None = None
    action: str = ""
    actor: str = ""
    service: str = ""
    request_id: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        out = {
            "operation": self.operation,
            "risk_level": self.risk_level,
            "tier": self.required_tier,
            "action": self.action,
            "actor": self.actor,
            "service": self.service,
            "request_id": self.request_id,
        }
        if self.extra:
            out["extra"] = self.extra
        return out


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    tier: str = "none"
    reason: str = ""
    verifier: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "tier": self.tier,
            "reason": self.reason,
            "verifier": self.verifier,
            "details": dict(self.details),
        }


class AuthVerifier(Protocol):
    """Pluggable proof interface; implementations must fail closed."""

    name: str

    def required_tier(self, risk_level: str) -> str | None:
        """Return the proof tier for a risk level, or ``None`` if no proof is needed."""

    def verify(self, context: VerificationContext) -> VerificationResult:
        """Check that the operator currently proves ``context.required_tier``."""


def parse_risk_tier_map(raw: str | dict[str, str] | None) -> dict[str, str]:
    """Validate a declarative risk_level -> tier mapping."""
    if raw is None or raw == "":
        return dict(DEFAULT_RISK_TIERS)
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise VerificationError("invalid HITL_AUTH_VERIFIER_TIERS", "auth_config", 503) from exc
    else:
        data = raw
    if not isinstance(data, dict) or not data:
        raise VerificationError("HITL_AUTH_VERIFIER_TIERS must be a non-empty object", "auth_config", 503)
    mapping: dict[str, str] = {}
    for key, value in data.items():
        if key not in RISK_LEVELS or not isinstance(value, str) or value not in KNOWN_TIERS:
            raise VerificationError(f"invalid tier mapping: {key!r} -> {value!r}", "auth_config", 503)
        mapping[str(key)] = value
    for level in RISK_LEVELS:
        mapping.setdefault(level, DEFAULT_RISK_TIERS[level])
    return mapping


def _resolve_tier(mapping: dict[str, str], risk_level: str) -> str | None:
    if risk_level not in RISK_LEVELS:
        raise VerificationError(f"invalid risk_level: {risk_level!r}", "auth_config", 503)
    tier = mapping.get(risk_level, DEFAULT_RISK_TIERS[risk_level])
    return None if tier == "none" else tier


def _timeout_from_env(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise VerificationError(f"invalid {name}: {raw}", "auth_config", 503) from exc
    if not math.isfinite(value) or value <= 0:
        raise VerificationError(f"{name} must be a positive finite number", "auth_config", 503)
    return value


class NoneAuthVerifier:
    """No external dependency: passes in headless/CI/prototype mode."""

    name = "none"

    def __init__(self) -> None:
        self.tier_map = dict(DEFAULT_RISK_TIERS)

    def required_tier(self, risk_level: str) -> str | None:
        return None

    def verify(self, context: VerificationContext) -> VerificationResult:
        return VerificationResult(ok=True, tier="none", reason="no_auth_verifier", verifier=self.name)


class _TierMappedVerifier:
    """Shared declarative risk_level -> tier resolution for real verifiers."""

    name = "base"

    def __init__(self, tier_map: str | dict[str, str] | None = None) -> None:
        self.tier_map = parse_risk_tier_map(tier_map if tier_map is not None else os.environ.get("HITL_AUTH_VERIFIER_TIERS"))

    def required_tier(self, risk_level: str) -> str | None:
        return _resolve_tier(self.tier_map, risk_level)


class AuthCoreVerifier(_TierMappedVerifier):
    """Talks to an auth-core daemon over its newline-delimited JSON Unix socket.

    Wire format (same as ``auth_core.daemon.DaemonClient``)::

        -> {"op": "verify", "tier": "standard", "factor": "any", ...}
        <- {"ok": true, "result": {"granted": true, "tier": "standard", ...}}

    Protocol faults, daemon errors and ``granted: false`` all fail closed.
    """

    name = "auth-core"

    def __init__(
        self,
        socket_path: str | None = None,
        *,
        tier_map: str | dict[str, str] | None = None,
        timeout: float | None = None,
        factor: str = "any",
    ) -> None:
        super().__init__(tier_map)
        self.socket_path = socket_path or os.environ.get("AUTH_CORE_SOCKET") or DEFAULT_SOCKET
        self.timeout = timeout if timeout is not None else _timeout_from_env("AUTH_CORE_TIMEOUT", DEFAULT_REQUEST_TIMEOUT)
        self.factor = factor

    def verify(self, context: VerificationContext) -> VerificationResult:
        tier = context.required_tier or self.required_tier(context.risk_level)
        if tier is None or tier == "none":
            return VerificationResult(ok=True, tier="none", reason="no_proof_required", verifier=self.name)

        payload: dict[str, Any] = {"op": "verify", "tier": tier, "factor": self.factor}
        token = context.extra.get("auth_core_token") or os.environ.get("AUTH_CORE_TOKEN")
        if token:
            payload["token"] = str(token)
        username = context.extra.get("username") or os.environ.get("AUTH_CORE_USERNAME")
        if username:
            payload["username"] = str(username)

        raw = self._call(payload)
        if not isinstance(raw, dict):
            raise VerificationError("auth-core answered a non-object", "auth_unavailable", 503)
        if raw.get("ok") is not True:
            err = raw.get("error") or {}
            message = str(err.get("message") or "auth-core refused the request")
            raise VerificationError(f"auth-core: {message}", "auth_unavailable", 503)
        result = raw.get("result")
        if not isinstance(result, dict):
            raise VerificationError("auth-core answered without a result", "auth_unavailable", 503)
        if result.get("granted") is not True:
            reason = str(result.get("reason") or "auth-core denied the tier")
            raise VerificationError(reason, "auth_denied", 403)
        return VerificationResult(
            ok=True,
            tier=str(result.get("tier") or tier),
            reason=str(result.get("reason") or "granted"),
            verifier=self.name,
            details={"session": result.get("session"), "exit_code": result.get("exit_code")},
        )

    def _call(self, payload: dict[str, Any]) -> Any:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                buf = bytearray()
                while b"\n" not in buf and len(buf) < 65536:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
        except (OSError, TimeoutError) as exc:
            raise VerificationError(
                f"auth-core unavailable at {self.socket_path}: {exc}", "auth_unavailable", 503
            ) from exc
        line = bytes(buf).split(b"\n", 1)[0].strip()
        if not line:
            raise VerificationError("auth-core closed the socket without an answer", "auth_unavailable", 503)
        try:
            return json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise VerificationError("auth-core answered non-JSON", "auth_unavailable", 503) from exc


class HttpAuthVerifier(_TierMappedVerifier):
    """Generic HTTP POST verification endpoint for custom/remote providers.

    Sends ``POST HITL_AUTH_VERIFIER_URL`` with a JSON body describing the
    requested proof (``tier``, ``risk_level``, ``operation``, ``action``,
    ``actor``, ``service``, ``request_id``). Expects ``{"granted": true}``
    (``{"ok": true, "granted": true}`` is also accepted). Anything else fails
    closed.
    """

    name = "http"

    def __init__(
        self,
        url: str | None = None,
        *,
        token: str | None = None,
        tier_map: str | dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> None:
        super().__init__(tier_map)
        self.url = url if url is not None else os.environ.get("HITL_AUTH_VERIFIER_URL", "")
        if not self.url:
            raise VerificationError("HITL_AUTH_VERIFIER_URL is required", "auth_config", 503)
        self.token = token if token is not None else os.environ.get("HITL_AUTH_VERIFIER_TOKEN", "")
        self.timeout = timeout if timeout is not None else _timeout_from_env("HITL_AUTH_VERIFIER_TIMEOUT", DEFAULT_HTTP_TIMEOUT)
        if self.timeout > 30:
            # Keep remote verification bounded; local biometric sockets may take longer.
            self.timeout = 30.0

    def verify(self, context: VerificationContext) -> VerificationResult:
        tier = context.required_tier or self.required_tier(context.risk_level)
        if tier is None or tier == "none":
            return VerificationResult(ok=True, tier="none", reason="no_proof_required", verifier=self.name)
        body = dict(context.as_dict(), tier=tier)
        data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            code = "auth_denied" if exc.code in (401, 403) else "auth_unavailable"
            status = 403 if code == "auth_denied" else 503
            raise VerificationError(f"auth verifier HTTP {exc.code}", code, status) from exc
        except (urllib.error.URLError, TimeoutError, ValueError, UnicodeDecodeError) as exc:
            raise VerificationError(f"auth verifier unreachable or invalid: {exc}", "auth_unavailable", 503) from exc
        if not isinstance(raw, dict) or raw.get("granted") is not True:
            reason = str(raw.get("reason") or "auth verifier denied the tier") if isinstance(raw, dict) else "invalid verifier answer"
            raise VerificationError(reason, "auth_denied", 403)
        return VerificationResult(
            ok=True,
            tier=str(raw.get("tier") or tier),
            reason=str(raw.get("reason") or "granted"),
            verifier=self.name,
            details={k: v for k, v in raw.items() if k not in ("granted", "reason")},
        )


def auth_verifier_from_env() -> AuthVerifier:
    """Build the configured AuthVerifier; unknown modes fail closed."""
    mode = os.environ.get("HITL_AUTH_VERIFIER", "none").strip().lower()
    if mode == "none":
        return NoneAuthVerifier()
    if mode == "auth-core":
        return AuthCoreVerifier()
    if mode == "http":
        return HttpAuthVerifier()
    raise VerificationError(f"unknown HITL_AUTH_VERIFIER: {mode}", "auth_config", 503)
