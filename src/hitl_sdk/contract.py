"""Canonical universal HITL contract, signing and backends (stdlib only)."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

DEFAULT_TIMEOUT_SEC = 600
ALLOWED_STATUS = ("approved", "rejected", "adjusted")


class ApprovalError(RuntimeError):
    """Raised when an approval cannot be completed or is invalid."""


class LockedFieldError(ApprovalError):
    """Raised when an edited payload modifies a locked field."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _field_parts(path: str) -> list[str]:
    parts = [part for part in path.split(".") if part]
    if parts and parts[0] in ("payload", "$"):
        parts = parts[1:]
    return parts


def _get_path(data: dict[str, Any], path: str) -> Any:
    cur: Any = data
    for part in _field_parts(path):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


@dataclass
class ApprovalRequest:
    service: str
    action: str
    payload: dict[str, Any]
    original_payload: dict[str, Any] = field(default_factory=dict)
    actor: str = ""
    rationale: str = ""
    display_context: dict[str, Any] = field(default_factory=dict)
    locked_fields: list[str] = field(default_factory=list)
    review_mode: str = "card"
    risk_level: str = "medium"
    expires_at: float = 0.0
    created_at: float = 0.0
    callback_url: str | None = None
    request_id: str = ""

    def __post_init__(self) -> None:
        now = time.time()
        if not self.created_at:
            self.created_at = now
        if not self.expires_at:
            self.expires_at = now + DEFAULT_TIMEOUT_SEC
        if not self.request_id:
            self.request_id = uuid.uuid4().hex
        if not self.original_payload:
            self.original_payload = json.loads(canonical_json(self.payload))
        if self.review_mode not in ("card", "diff", "text"):
            raise ApprovalError(f"invalid review_mode: {self.review_mode}")
        if self.risk_level not in ("low", "medium", "high", "critical"):
            raise ApprovalError(f"invalid risk_level: {self.risk_level}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovalRequest":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    def validate(self) -> None:
        if not self.request_id or len(self.request_id) < 8:
            raise ApprovalError("invalid request_id")
        if not self.service or not self.action:
            raise ApprovalError("service and action are required")
        if self.expires_at <= time.time():
            raise ApprovalError("request expired")


@dataclass
class ApprovalResponse:
    request_id: str
    status: str
    payload: dict[str, Any] = field(default_factory=dict)
    comment: str = ""
    edited: bool = False
    reviewer: str = ""
    signature: str = ""
    nonce: str = ""
    timestamp: float = 0.0

    def __post_init__(self) -> None:
        if self.status not in ALLOWED_STATUS:
            raise ApprovalError(f"invalid status: {self.status}")
        if not self.timestamp:
            self.timestamp = time.time()
        if not self.nonce:
            self.nonce = uuid.uuid4().hex

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovalResponse":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


def signing_payload(response: ApprovalResponse) -> dict[str, Any]:
    return {
        "request_id": response.request_id,
        "status": response.status,
        "payload": response.payload,
        "comment": response.comment,
        "edited": response.edited,
        "reviewer": response.reviewer,
        "nonce": response.nonce,
        "timestamp": response.timestamp,
    }


def sign_response(response: ApprovalResponse, secret: str) -> str:
    if not secret:
        raise ApprovalError("HITL_SIGNING_SECRET is required")
    digest = hmac.new(
        secret.encode("utf-8"),
        canonical_json(signing_payload(response)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    response.signature = digest
    return digest


def verify_response(response: ApprovalResponse, secret: str) -> bool:
    if not secret or not isinstance(response.signature, str) or not response.signature:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        canonical_json(signing_payload(response)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, response.signature)


def validate_edited_payload(
    original: dict[str, Any], edited: dict[str, Any], locked_fields: list[str]
) -> None:
    for path in locked_fields:
        before = _get_path(original, path)
        after = _get_path(edited, path)
        if canonical_json(before) != canonical_json(after):
            raise LockedFieldError(f"locked field modified: {'.'.join(_field_parts(path)) or path}")


class HitlProvider(Protocol):
    def request_approval(self, request: ApprovalRequest) -> ApprovalResponse: ...


class ExternalBackend:
    """Talks to hitl-core: creates a review, polls until signed decision."""

    def __init__(
        self,
        url: str,
        token: str,
        secret: str,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        poll_interval: float = 0.5,
    ) -> None:
        if not url or not token or not secret:
            raise ApprovalError("HITL_URL, HITL_TOKEN and HITL_SIGNING_SECRET are required")
        self.url = url.rstrip("/")
        self.token = token
        self.secret = secret
        self.timeout = timeout
        self.poll_interval = poll_interval

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = canonical_json(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.url + path,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=max(0.05, min(5, self.timeout))) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise ApprovalError(f"hitl-core HTTP {exc.code}: {path}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ApprovalError(f"hitl-core unreachable: {path}: {exc}") from exc

    def _validate_decision(
        self, request: ApprovalRequest, data: dict[str, Any]
    ) -> ApprovalResponse | None:
        if data.get("status") in ("pending", None) or not data.get("response"):
            return None
        response = ApprovalResponse.from_dict(data["response"])
        if not verify_response(response, self.secret):
            raise ApprovalError("invalid HITL signature")
        now = time.time()
        ts = response.timestamp
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            raise ApprovalError("invalid response timestamp")
        try:
            skew = float(os.environ.get("HITL_TIMESTAMP_SKEW_SECONDS", "300"))
        except ValueError as exc:
            raise ApprovalError("invalid timestamp skew configuration") from exc
        if not math.isfinite(skew):
            raise ApprovalError("invalid timestamp skew configuration")
        if response.request_id != request.request_id:
            raise ApprovalError("response request_id does not match request")
        if ts <= 0 or ts > now or (skew > 0 and now - ts > skew):
            raise ApprovalError("response timestamp is not fresh")
        if not isinstance(response.nonce, str) or not response.nonce:
            raise ApprovalError("missing response nonce")
        validate_edited_payload(
            request.original_payload, response.payload, request.locked_fields
        )
        return response

    def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        request.validate()
        created = self._request("POST", "/approvals", request.to_dict())
        if created.get("bypassed"):
            response = self._validate_decision(request, created)
            if response is not None:
                return response
            raise ApprovalError("invalid bypass response")
        deadline = min(time.time() + self.timeout, request.expires_at)
        while time.time() < deadline:
            data = self._request("GET", f"/approvals/{request.request_id}")
            response = self._validate_decision(request, data)
            if response is not None:
                return response
            time.sleep(self.poll_interval)
        raise ApprovalError("approval timed out")


class LocalWebBackend:
    """Loopback review backend preserving legacy proxy HITL for tests."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT_SEC) -> None:
        self.timeout = timeout
        self._pending: dict[str, ApprovalRequest] = {}
        self._decisions: dict[str, ApprovalResponse] = {}

    def request_approval(self, request: ApprovalRequest) -> ApprovalResponse:
        request.validate()
        self._pending[request.request_id] = request
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            decision = self._decisions.pop(request.request_id, None)
            if decision is not None:
                return decision
            time.sleep(0.05)
        raise ApprovalError("local-web approval timed out")

    def submit(self, response: ApprovalResponse) -> None:
        request = self._pending.get(response.request_id)
        if request is not None:
            validate_edited_payload(request.original_payload, response.payload, request.locked_fields)
        self._decisions[response.request_id] = response


def _timeout_from_env() -> float:
    raw = os.environ.get("HITL_TIMEOUT", "")
    if not raw:
        return DEFAULT_TIMEOUT_SEC
    try:
        timeout = float(raw)
    except ValueError as exc:
        raise ApprovalError(f"invalid HITL_TIMEOUT: {raw}") from exc
    if not math.isfinite(timeout) or timeout <= 0:
        raise ApprovalError("HITL_TIMEOUT must be a positive finite number")
    return timeout


def provider_from_env() -> HitlProvider:
    backend = os.environ.get("HITL_BACKEND", "local-web")
    timeout = _timeout_from_env()
    if backend == "external":
        return ExternalBackend(
            url=os.environ.get("HITL_URL", ""),
            token=os.environ.get("HITL_TOKEN", ""),
            secret=os.environ.get("HITL_SIGNING_SECRET", ""),
            timeout=timeout,
        )
    if backend == "local-web":
        return LocalWebBackend(timeout=timeout)
    raise ApprovalError(f"unknown HITL_BACKEND: {backend}")
