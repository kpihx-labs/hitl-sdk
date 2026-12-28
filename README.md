# hitl-sdk

Universal Human-In-The-Loop (HITL) contract, HMAC-SHA256 signing, locked-field verification, `AuthPolicy` evaluation, and pluggable backends (`LocalWebBackend` and `ExternalBackend`) for agnostic services.

> **Status: Prototype.** Standalone library — no daemon or global installation required.

## Usage

```python
from hitl_sdk import ApprovalRequest, ExternalBackend

backend = ExternalBackend(
    url="http://127.0.0.1:7678",
    token="<session-token>",
    signing_secret="<signing-secret>",
)
```

## Development

```bash
uv run pytest
```

## License

Business Source License 1.1 (`LICENSE`), converting to `AGPL-3.0-only` on the Change Date.
