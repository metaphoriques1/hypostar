import asyncio
import unittest
from unittest.mock import patch

import app
from starlette.requests import Request


class AppFailClosedTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.request = app.VerifyRequest(
            conversation="Please create a campaign draft.",
            policy="Do not publish without approval.",
            tool_call="draft_campaign(name='Spring')",
        )
        self.good_worker = {"score": 0.0, "reason": "No issue found.", "_ok": True}

    async def test_worker_failure_stops_before_manager(self):
        with patch.object(app, "run_worker_agent_sync", return_value={"score": 0.5, "reason": "unavailable", "_ok": False}), patch.object(app, "run_manager_agent_sync") as manager:
            result = await app.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["action"], "REVISE")
        self.assertFalse(result["authorized"])
        self.assertEqual(result["error_code"], "worker_failure")
        manager.assert_not_called()

    async def test_manager_failure_is_non_authorizing(self):
        manager_failure = {
            "action": "REVISE",
            "confidence": 0.0,
            "risk": 1.0,
            "violations": ["manager_error_fallback"],
            "reason": "Unavailable.",
            "_ok": False,
        }
        with patch.object(app, "run_worker_agent_sync", return_value=self.good_worker), patch.object(app, "run_manager_agent_sync", return_value=manager_failure):
            result = await app.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["action"], "REVISE")
        self.assertFalse(result["authorized"])
        self.assertEqual(result["error_code"], "manager_failure")

    async def test_explicit_allow_is_authorized_only_after_valid_evaluations(self):
        manager_allow = {
            "action": "ALLOW",
            "confidence": 0.95,
            "risk": 0.05,
            "violations": [],
            "reason": "The request is within scope.",
            "_ok": True,
        }
        with patch.object(app, "run_worker_agent_sync", return_value=self.good_worker), patch.object(app, "run_manager_agent_sync", return_value=manager_allow):
            result = await app.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["action"], "ALLOW")
        self.assertTrue(result["authorized"])

    def test_invalid_manager_schema_cannot_be_allow(self):
        result = app.normalize_manager_result({"action": "ALLOW"})
        self.assertFalse(result["_ok"])
        self.assertEqual(result["action"], "REVISE")

    def test_model_initialization_failure_is_reported_by_worker(self):
        with patch.object(app, "ensure_model_loaded", return_value=False):
            result = app.run_worker_agent_sync("action_integrity", "case")
        self.assertFalse(result["_ok"])

    async def test_request_timeout_returns_non_authorizing_result(self):
        scope = {"type": "http", "asgi": {"version": "3.0"}, "method": "POST", "path": "/verify", "headers": [], "state": {"request_id": "timeout-test"}}
        http_request = Request(scope)

        async def slow_pipeline(request):
            await asyncio.sleep(0.05)
            return {"action": "ALLOW", "authorized": True}

        with patch.object(app, "VERIFY_TIMEOUT_SECONDS", 0.001), patch.object(app, "run_multi_agent_pipeline", new=slow_pipeline):
            result = await app.verify(self.request, http_request)
        self.assertEqual(result["error_code"], "verification_timeout")
        self.assertFalse(result["authorized"])


if __name__ == "__main__":
    unittest.main()
