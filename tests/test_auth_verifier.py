"""Tests for the pluggable AuthVerifier and its three implementations."""

from __future__ import annotations

import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from hitl_sdk import (
    DEFAULT_RISK_TIERS,
    AuthCoreVerifier,
    HttpAuthVerifier,
    NoneAuthVerifier,
    VerificationContext,
    VerificationError,
    auth_verifier_from_env,
    parse_risk_tier_map,
)

ENV_KEYS = (
    "HITL_AUTH_VERIFIER",
    "HITL_AUTH_VERIFIER_TIERS",
    "HITL_AUTH_VERIFIER_URL",
    "HITL_AUTH_VERIFIER_TOKEN",
    "HITL_AUTH_VERIFIER_TIMEOUT",
    "AUTH_CORE_SOCKET",
    "AUTH_CORE_TIMEOUT",
)


class EnvCase(unittest.TestCase):
    def setUp(self) -> None:
        self.saved = {key: os.environ.get(key) for key in ENV_KEYS}

    def tearDown(self) -> None:
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class TierMappingTests(EnvCase):
    def test_default_mapping(self) -> None:
        self.assertEqual(
            parse_risk_tier_map(None),
            {"low": "none", "medium": "relaxed", "high": "standard", "critical": "critical"},
        )
        self.assertEqual(DEFAULT_RISK_TIERS["high"], "standard")

    def test_custom_mapping_from_json(self) -> None:
        mapping = parse_risk_tier_map('{"high": "critical", "critical": "critical"}')
        self.assertEqual(mapping["high"], "critical")
        self.assertEqual(mapping["low"], "none")
        verifier = AuthCoreVerifier("/tmp/no-such.sock", tier_map=mapping)
        self.assertEqual(verifier.required_tier("medium"), "relaxed")
        self.assertEqual(verifier.required_tier("high"), "critical")
        self.assertIsNone(verifier.required_tier("low"))

    def test_invalid_mapping_fails_closed(self) -> None:
        for raw in ("not-json", "[]", '{"bogus": "critical"}', '{"high": "impossible"}'):
            with self.subTest(raw=raw), self.assertRaises(VerificationError):
                parse_risk_tier_map(raw)
        with self.assertRaises(VerificationError):
            AuthCoreVerifier("/tmp/x").required_tier("bogus")

    def test_from_env_selection(self) -> None:
        os.environ.pop("HITL_AUTH_VERIFIER", None)
        self.assertIsInstance(auth_verifier_from_env(), NoneAuthVerifier)

        os.environ["HITL_AUTH_VERIFIER"] = "none"
        verifier = auth_verifier_from_env()
        self.assertIsInstance(verifier, NoneAuthVerifier)
        self.assertIsNone(verifier.required_tier("critical"))
        self.assertTrue(verifier.verify(VerificationContext(required_tier="critical")).ok)

        os.environ["HITL_AUTH_VERIFIER"] = "auth-core"
        os.environ["AUTH_CORE_SOCKET"] = "/tmp/custom/daemon.sock"
        verifier = auth_verifier_from_env()
        self.assertIsInstance(verifier, AuthCoreVerifier)
        self.assertEqual(verifier.socket_path, "/tmp/custom/daemon.sock")
        self.assertEqual(verifier.required_tier("medium"), "relaxed")

        os.environ["HITL_AUTH_VERIFIER"] = "http"
        os.environ["HITL_AUTH_VERIFIER_URL"] = "http://127.0.0.1:9/verify"
        os.environ["HITL_AUTH_VERIFIER_TIERS"] = '{"medium": "none"}'
        verifier = auth_verifier_from_env()
        self.assertIsInstance(verifier, HttpAuthVerifier)
        self.assertIsNone(verifier.required_tier("medium"))
        self.assertEqual(verifier.required_tier("high"), "standard")

        os.environ["HITL_AUTH_VERIFIER"] = "unknown"
        with self.assertRaises(VerificationError) as ctx:
            auth_verifier_from_env()
        self.assertEqual(ctx.exception.code, "auth_config")

        os.environ["HITL_AUTH_VERIFIER"] = "http"
        os.environ.pop("HITL_AUTH_VERIFIER_URL", None)
        with self.assertRaises(VerificationError):
            auth_verifier_from_env()


class AuthCoreVerifierTests(EnvCase):
    def setUp(self) -> None:
        super().setUp()
        self.tmp = TemporaryDirectory()
        self.socket_path = str(Path(self.tmp.name) / "daemon.sock")
        self.requests: list[dict] = []
        self.answers: list[dict] = []
        self.raw_answer: bytes | None = None
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.socket_path)
        self.server.listen(8)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.server.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
            except (OSError, TimeoutError):
                continue
            with conn:
                conn.settimeout(2)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                if buf.strip():
                    self.requests.append(json.loads(buf.decode("utf-8")))
                    if self.raw_answer is not None:
                        conn.sendall(self.raw_answer)
                    else:
                        answer = self.answers.pop(0) if self.answers else {"ok": True, "result": {"granted": True}}
                        conn.sendall((json.dumps(answer) + "\n").encode("utf-8"))

    def tearDown(self) -> None:
        self.stop.set()
        self.server.close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()
        super().tearDown()

    def test_real_daemon_protocol_grant_and_deny(self) -> None:
        self.answers = [
            {"ok": True, "result": {"granted": True, "tier": "standard", "reason": "fingerprint", "exit_code": 0}},
            {"ok": True, "result": {"granted": False, "tier": "critical", "reason": "policy denied", "exit_code": 1}},
        ]
        verifier = AuthCoreVerifier(self.socket_path)
        ctx = VerificationContext(operation="decision", risk_level="high", action="send", actor="op")
        out = verifier.verify(ctx)
        self.assertTrue(out.ok)
        self.assertEqual(out.tier, "standard")
        self.assertEqual(self.requests[0]["op"], "verify")
        self.assertEqual(self.requests[0]["tier"], "standard")
        self.assertEqual(self.requests[0]["factor"], "any")

        with self.assertRaises(VerificationError) as err:
            verifier.verify(VerificationContext(operation="unlock", risk_level="critical", required_tier="critical"))
        self.assertEqual(err.exception.code, "auth_denied")
        self.assertEqual(err.exception.http_status, 403)
        self.assertEqual(self.requests[1]["tier"], "critical")

    def test_low_risk_needs_no_socket_call(self) -> None:
        verifier = AuthCoreVerifier(self.socket_path)
        out = verifier.verify(VerificationContext(risk_level="low"))
        self.assertTrue(out.ok)
        self.assertEqual(out.reason, "no_proof_required")
        self.assertEqual(self.requests, [])

    def test_daemon_error_missing_socket_and_garbage_fail_closed(self) -> None:
        verifier = AuthCoreVerifier(self.socket_path)
        self.answers = [{"ok": False, "error": {"message": "daemon fault"}, "exit_code": 4}]
        with self.assertRaises(VerificationError) as err:
            verifier.verify(VerificationContext(risk_level="high"))
        self.assertEqual(err.exception.code, "auth_unavailable")

        self.raw_answer = b"not-json\n"
        with self.assertRaises(VerificationError):
            verifier.verify(VerificationContext(risk_level="high"))
        self.raw_answer = None

        self.answers = [{"ok": True, "result": "wrong"}]
        with self.assertRaises(VerificationError):
            verifier.verify(VerificationContext(risk_level="high"))

        missing = AuthCoreVerifier(str(Path(self.tmp.name) / "absent.sock"))
        with self.assertRaises(VerificationError) as err:
            missing.verify(VerificationContext(risk_level="high"))
        self.assertEqual(err.exception.code, "auth_unavailable")
        self.assertEqual(err.exception.http_status, 503)


class HttpAuthVerifierTests(EnvCase):
    def setUp(self) -> None:
        super().setUp()
        self.received: list[dict] = []
        self.answers: list[tuple[int, dict | bytes]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                outer.received.append(
                    {
                        "body": json.loads(self.rfile.read(length).decode("utf-8")),
                        "authorization": self.headers.get("Authorization"),
                    }
                )
                code, payload = outer.answers.pop(0) if outer.answers else (200, {"granted": True})
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/verify"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        super().tearDown()

    def test_grant_deny_and_config(self) -> None:
        self.answers = [(200, {"ok": True, "granted": True, "tier": "standard"}), (403, {"granted": False})]
        verifier = HttpAuthVerifier(self.url, token="proof-token")
        ctx = VerificationContext(operation="decision", risk_level="high", action="send", actor="op")
        out = verifier.verify(ctx)
        self.assertTrue(out.ok)
        self.assertEqual(out.tier, "standard")
        self.assertEqual(self.received[0]["body"]["tier"], "standard")
        self.assertEqual(self.received[0]["body"]["action"], "send")
        self.assertEqual(self.received[0]["authorization"], "Bearer proof-token")

        with self.assertRaises(VerificationError) as err:
            verifier.verify(ctx)
        self.assertEqual(err.exception.code, "auth_denied")
        self.assertEqual(err.exception.http_status, 403)

    def test_unavailable_and_invalid_answers_fail_closed(self) -> None:
        verifier = HttpAuthVerifier(self.url, timeout=2)
        self.answers = [(500, {"error": "down"})]
        with self.assertRaises(VerificationError) as err:
            verifier.verify(VerificationContext(risk_level="critical"))
        self.assertEqual(err.exception.code, "auth_unavailable")

        self.answers = [(200, b"garbage")]
        with self.assertRaises(VerificationError):
            verifier.verify(VerificationContext(risk_level="critical"))

        self.answers = [(200, {"granted": False, "reason": "no proof"})]
        with self.assertRaises(VerificationError) as err:
            verifier.verify(VerificationContext(risk_level="critical"))
        self.assertEqual(err.exception.code, "auth_denied")

        out = verifier.verify(VerificationContext(risk_level="low"))
        self.assertTrue(out.ok)
        self.assertEqual(out.reason, "no_proof_required")

        down = HttpAuthVerifier("http://127.0.0.1:1/verify", timeout=1)
        with self.assertRaises(VerificationError) as err:
            down.verify(VerificationContext(risk_level="high"))
        self.assertEqual(err.exception.code, "auth_unavailable")


if __name__ == "__main__":
    unittest.main()
