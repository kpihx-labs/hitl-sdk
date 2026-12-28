"""Tests for the universal HITL contract."""

import json
import os
import time
import unittest
from pathlib import Path

from hitl_sdk import (
    ApprovalError,
    ApprovalRequest,
    ApprovalResponse,
    ExternalBackend,
    LocalWebBackend,
    LockedFieldError,
    canonical_json,
    provider_from_env,
    sign_response,
    validate_edited_payload,
    verify_response,
)

SECRET = "test-signing-secret"


def make_request(**overrides):
    payload = {"to": "team@example.org", "subject": "Hello", "body": "Original body"}
    data = {
        "service": "mail-proxy",
        "action": "message-send",
        "actor": "dona-ubuntu",
        "rationale": "Reply to inbound thread",
        "payload": payload,
        "locked_fields": ["to"],
        "risk_level": "high",
    }
    data.update(overrides)
    return ApprovalRequest(**data)


class ContractTests(unittest.TestCase):
    def test_request_roundtrip_and_schema(self):
        req = make_request()
        self.assertEqual(ApprovalRequest.from_dict(req.to_dict()).to_dict(), req.to_dict())
        schema = json.loads(
            (Path(__file__).resolve().parents[1] / "schemas/approval.json").read_text()
        )
        for key in schema["required"]:
            self.assertIn(key, req.to_dict())
        req.validate()

    def test_signature_roundtrip_and_tamper(self):
        resp = ApprovalResponse(request_id="req-12345678", status="adjusted", payload={"body": "Edited"})
        sign_response(resp, SECRET)
        self.assertTrue(verify_response(resp, SECRET))
        self.assertFalse(verify_response(resp, "wrong-secret"))
        resp.comment = "tampered"
        self.assertFalse(verify_response(resp, SECRET))

    def test_locked_fields(self):
        original = {"to": "a@example.org", "meta": {"thread": "t1"}, "body": "hi"}
        validate_edited_payload(original, dict(original, body="edited"), ["to", "meta.thread"])
        with self.assertRaises(LockedFieldError):
            validate_edited_payload(original, dict(original, to="b@example.org"), ["to"])
        with self.assertRaises(LockedFieldError):
            validate_edited_payload(original, {"to": "a@example.org", "meta": {"thread": "t2"}}, ["meta.thread"])

    def test_local_web_backend(self):
        backend = LocalWebBackend(timeout=1)
        req = make_request()
        resp = ApprovalResponse(request_id=req.request_id, status="approved", payload=req.payload)
        sign_response(resp, SECRET)
        backend.submit(resp)
        out = backend.request_approval(req)
        self.assertEqual(out.status, "approved")
        self.assertTrue(verify_response(out, SECRET))

    def test_local_web_locked_reject(self):
        import threading

        backend = LocalWebBackend(timeout=2)
        req = make_request()
        errors = []

        def drive():
            try:
                backend.request_approval(req)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=drive, daemon=True)
        thread.start()
        bad = ApprovalResponse(
            request_id=req.request_id, status="adjusted", payload={"to": "other@example.org", "subject": "x", "body": "y"}
        )
        sign_response(bad, SECRET)
        with self.assertRaises(LockedFieldError):
            backend.submit(bad)
        thread.join(timeout=3)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ApprovalError)  # fail-closed after rejected edit
        self.assertNotIn(req.request_id, backend._decisions)

    def test_expired_request(self):
        req = make_request(expires_at=1.0)
        with self.assertRaises(ApprovalError):
            req.validate()

    def test_external_backend_requires_config(self):
        with self.assertRaises(ApprovalError):
            ExternalBackend("", "", "")

    def test_canonical_json_stability(self):
        self.assertEqual(canonical_json({"b": 1, "a": 2}), '{"a":2,"b":1}')

    def test_verify_response_requires_string_signature(self):
        resp = ApprovalResponse(request_id="req-12345678", status="approved")
        sign_response(resp, SECRET)
        resp.signature = {"digest": resp.signature}
        self.assertFalse(verify_response(resp, SECRET))

    def test_prefix_normalized_locked_fields(self):
        original = {"to": "a@example.org", "meta": {"thread": "t1"}, "body": "hi"}
        validate_edited_payload(
            original, dict(original, body="edited"), ["payload.to", "$.meta.thread"]
        )
        with self.assertRaises(LockedFieldError):
            validate_edited_payload(original, dict(original, to="b@example.org"), ["payload.to"])
        with self.assertRaises(LockedFieldError):
            validate_edited_payload(
                original, {"to": "a@example.org", "meta": {"thread": "t2"}}, ["$.meta.thread"]
            )

    def test_provider_from_env_timeout(self):
        keys = ("HITL_BACKEND", "HITL_URL", "HITL_TOKEN", "HITL_SIGNING_SECRET", "HITL_TIMEOUT")
        saved = {key: os.environ.get(key) for key in keys}
        try:
            os.environ.update(
                {
                    "HITL_BACKEND": "external",
                    "HITL_URL": "http://127.0.0.1:7678",
                    "HITL_TOKEN": "token",
                    "HITL_SIGNING_SECRET": SECRET,
                    "HITL_TIMEOUT": "42.5",
                }
            )
            provider = provider_from_env()
            self.assertIsInstance(provider, ExternalBackend)
            self.assertEqual(provider.timeout, 42.5)
            os.environ["HITL_TIMEOUT"] = "0"
            with self.assertRaises(ApprovalError):
                provider_from_env()
            os.environ["HITL_BACKEND"] = "local-web"
            os.environ["HITL_TIMEOUT"] = "7"
            self.assertEqual(provider_from_env().timeout, 7)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_external_backend_rejects_tampered_decision(self):
        req = make_request()
        backend = ExternalBackend(
            "http://127.0.0.1:1", "token", SECRET, timeout=1, poll_interval=0.01
        )

        def signed_record(**overrides):
            resp = ApprovalResponse(
                request_id=req.request_id, status="approved", payload=dict(req.payload)
            )
            sign_response(resp, SECRET)
            record = resp.to_dict()
            record.update(overrides)
            obj = ApprovalResponse.from_dict(record)
            sign_response(obj, SECRET)
            result = obj.to_dict()
            result.update(overrides)
            return {"status": "approved", "response": result}

        for override in (
            {"request_id": "other-request-id"},
            {"timestamp": 0.0},
            {"timestamp": time.time() + 60},
            {"nonce": ""},
        ):
            record = signed_record(**override)
            backend._request = lambda method, path, body=None, record=record: record
            with self.assertRaises(ApprovalError):
                backend.request_approval(req)

        backend._request = lambda method, path, body=None: signed_record()
        self.assertEqual(backend.request_approval(req).status, "approved")

    def test_external_backend_inline_bypass_skips_poll(self):
        req = make_request()
        resp = ApprovalResponse(
            request_id=req.request_id,
            status="approved",
            payload=dict(req.payload),
            reviewer="policy",
            comment="bypass:sudo_cache",
        )
        sign_response(resp, SECRET)
        created = {"bypassed": True, "status": "approved", "response": resp.to_dict()}
        calls = []
        backend = ExternalBackend("http://127.0.0.1:1", "token", SECRET, timeout=1, poll_interval=0.01)

        def fake_request(method, path, body=None):
            calls.append((method, path))
            return created

        backend._request = fake_request
        result = backend.request_approval(req)
        self.assertEqual(result.status, "approved")
        self.assertEqual(result.comment, "bypass:sudo_cache")
        self.assertEqual(calls, [("POST", "/approvals")])

        created["response"]["signature"] = "forged"
        with self.assertRaises(ApprovalError):
            backend.request_approval(req)


if __name__ == "__main__":
    unittest.main()
