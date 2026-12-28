"""Tests for time-windowed HITL bypass policy."""

import time
import unittest

from hitl_sdk import ApprovalRequest, AuthPolicy, UnlockWindow


def make_request(**overrides):
    data = {"service": "mail-proxy", "action": "message-send", "actor": "dona-ubuntu", "payload": {"to": "a@example.org"}}
    data.update(overrides)
    return ApprovalRequest(**data)


class AuthPolicyTests(unittest.TestCase):
    def test_fail_closed_by_default(self):
        bypass, reason = AuthPolicy().evaluate(make_request(), time.time())
        self.assertFalse(bypass)
        self.assertEqual(reason, "require_hitl")

    def test_sudo_cache_window(self):
        policy = AuthPolicy.from_dict({"sudo_cache_sec": 300})
        now = 1_700_000_000.0
        req = make_request(actor="dona-ubuntu")
        self.assertEqual(policy.evaluate(req, now + 100, cache_since=now, cache_actor="dona-ubuntu"), (True, "sudo_cache"))
        self.assertEqual(policy.evaluate(req, now + 400, cache_since=now, cache_actor="dona-ubuntu"), (False, "require_hitl"))
        self.assertEqual(policy.evaluate(req, now + 100, cache_since=now, cache_actor="other"), (False, "require_hitl"))

    def test_one_off_window_and_scope(self):
        policy = AuthPolicy.from_dict(
            {
                "windows": [
                    {
                        "id": "maintenance",
                        "start": 1_700_000_000,
                        "end": 1_700_000_600,
                        "actor": "dona-ubuntu",
                        "action": "message-send",
                    }
                ]
            }
        )
        req = make_request()
        self.assertEqual(policy.evaluate(req, 1_700_000_100), (True, "window:maintenance"))
        self.assertEqual(policy.evaluate(req, 1_700_000_700), (False, "require_hitl"))
        self.assertEqual(policy.evaluate(make_request(actor="other"), 1_700_000_100), (False, "require_hitl"))
        self.assertEqual(policy.evaluate(make_request(action="message-delete"), 1_700_000_100), (False, "require_hitl"))

    def test_daily_window_overnight(self):
        import datetime as dt

        policy = AuthPolicy.from_dict({"windows": [{"id": "night", "start": "22:00", "end": "07:00"}]})
        now = dt.datetime(2026, 12, 23, 23, 30).timestamp()
        self.assertEqual(policy.evaluate(make_request(), now), (True, "window:night"))
        now2 = dt.datetime(2026, 12, 23, 12, 0).timestamp()
        self.assertEqual(policy.evaluate(make_request(), now2), (False, "require_hitl"))

    def test_explicit_lock_overrides_everything(self):
        policy = AuthPolicy.from_dict({"sudo_cache_sec": 300, "explicit_lock": True})
        now = 1_700_000_000.0
        self.assertEqual(policy.evaluate(make_request(), now, cache_since=now, cache_actor="dona-ubuntu"), (False, "explicit_lock"))

    def test_roundtrip_and_validation(self):
        data = {"sudo_cache_sec": 60, "windows": [{"id": "w", "start": "08:00", "end": "09:00"}]}
        self.assertEqual(AuthPolicy.from_dict(data).to_dict()["windows"][0]["id"], "w")
        with self.assertRaises(Exception):
            AuthPolicy.from_dict({"sudo_cache_sec": -1})


if __name__ == "__main__":
    unittest.main()
