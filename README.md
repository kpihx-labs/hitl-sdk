# hitl-sdk

Universal Human-In-The-Loop (HITL) contract, HMAC-SHA256 signing, locked-field verification, `AuthPolicy` evaluation, pluggable review backends (`LocalWebBackend` and `ExternalBackend`), and a pluggable `AuthVerifier` for identity/tier proof — all agnostic stdlib code.

> **Status: Prototype.** Standalone library — no daemon or global installation required.

## Usage

```python
from hitl_sdk import ApprovalRequest, ExternalBackend, auth_verifier_from_env

backend = ExternalBackend(
    url="http://127.0.0.1:7678",
    token="<session-token>",
    signing_secret="<signing-secret>",
)
verifier = auth_verifier_from_env()  # HITL_AUTH_VERIFIER, default: none
```

## Pluggable AuthVerifier

Action review (what may be bypassed, by whom and when) and identity/tier proof
(does the operator prove a security tier *right now*) are separate concerns.
`AuthVerifier` is the interface for the second one:

```python
class AuthVerifier(Protocol):
    name: str
    def required_tier(self, risk_level: str) -> str | None: ...
    def verify(self, context: VerificationContext) -> VerificationResult: ...
```

Selected by `HITL_AUTH_VERIFIER` (default `none`, for headless/CI/prototype mode):

| Value | Implementation | Proof transport |
| ----- | -------------- | --------------- |
| `none` | `NoneAuthVerifier` | No external dependency; always passes, no tier required |
| `auth-core` | `AuthCoreVerifier` | Newline-delimited JSON over the auth-core Unix socket (`AUTH_CORE_SOCKET`, default `/tmp/auth-core/daemon.sock`), `{"op": "verify", "tier": ..., "factor": "any"}` |
| `http` | `HttpAuthVerifier` | HTTP POST of `VerificationContext` as JSON to `HITL_AUTH_VERIFIER_URL`, expecting `{"granted": true}` |

`VerificationError` is raised on denial, unavailability or protocol faults so
callers fail closed. Configuration is environment-only:

| Variable | Purpose | Default |
| -------- | ------- | ------- |
| `HITL_AUTH_VERIFIER` | `none`, `auth-core` or `http` | `none` |
| `HITL_AUTH_VERIFIER_TIERS` | JSON `risk_level -> tier` override | `{"low":"none","medium":"relaxed","high":"standard","critical":"critical"}` |
| `AUTH_CORE_SOCKET` | auth-core daemon socket path | `/tmp/auth-core/daemon.sock` |
| `AUTH_CORE_TIMEOUT` | socket request timeout (seconds) | `120` |
| `HITL_AUTH_VERIFIER_URL` | HTTP verifier endpoint (`http` mode) | required in `http` mode |
| `HITL_AUTH_VERIFIER_TOKEN` | Optional bearer token (`http` mode) | unset |
| `HITL_AUTH_VERIFIER_TIMEOUT` | HTTP verifier timeout (seconds, capped at 30) | `10` |

`low` maps to `none` (no proof required); `medium`, `high` and `critical` map
to `relaxed`, `standard` and `critical` respectively. Custom providers can be
plugged in by implementing the `AuthVerifier` protocol directly.

## Development

```bash
uv run pytest
```

## License

Business Source License 1.1 (`LICENSE`), converting to `AGPL-3.0-only` on the Change Date.
