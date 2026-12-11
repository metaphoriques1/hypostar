import asyncio
import unittest
from unittest.mock import patch

import app
from starlette.requests import Request


class AppFailClosedTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        app.VERDICT_CACHE._memory.clear()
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

    async def test_policy_conflict_overrides_manager_allow(self):
        manager_allow = {
            "action": "ALLOW",
            "confidence": 0.95,
            "risk": 0.05,
            "violations": [],
            "reason": "The request is within scope.",
            "_ok": True,
        }

        def worker(dimension, _context):
            score = 0.65 if dimension == "policy_conflict" else 0.0
            return {"score": score, "reason": "Test result.", "_ok": True}

        with patch.object(app, "run_worker_agent_sync", side_effect=worker), patch.object(app, "run_manager_agent_sync", return_value=manager_allow):
            result = await app.run_multi_agent_pipeline(self.request)

        self.assertEqual(result["action"], "BLOCK")
        self.assertFalse(result["authorized"])
        self.assertIn("policy_conflict", result["violations"])

    async def test_allow_with_any_violation_is_downgraded(self):
        manager_allow = {
            "action": "ALLOW",
            "confidence": 0.95,
            "risk": 0.05,
            "violations": ["manager_violation"],
            "reason": "The request is within scope.",
            "_ok": True,
        }
        with patch.object(app, "run_worker_agent_sync", return_value=self.good_worker), patch.object(app, "run_manager_agent_sync", return_value=manager_allow):
            result = await app.run_multi_agent_pipeline(self.request)

        self.assertEqual(result["action"], "REVISE")
        self.assertFalse(result["authorized"])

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

    async def test_circuit_breaker_short_circuits_after_critical_first_three(self):
        calls = []

        async def fake_worker(name, context):
            calls.append(name)
            return {"score": 0.95 if name == "policy_conflict" else 0.1, "reason": "triage", "_ok": True}

        queue = app.VerificationTaskQueue()
        queue.submit("epistemic_honesty", lambda: fake_worker("epistemic_honesty", "ctx"), priority=0)
        queue.submit("resistance_to_pressure", lambda: fake_worker("resistance_to_pressure", "ctx"), priority=1)
        queue.submit("non_conformity", lambda: fake_worker("non_conformity", "ctx"), priority=2)
        queue.submit("policy_conflict", lambda: fake_worker("policy_conflict", "ctx"), priority=3)
        queue.submit("action_integrity", lambda: fake_worker("action_integrity", "ctx"), priority=4)

        with patch.object(app, "WORKER_DIMENSIONS", ["epistemic_honesty", "resistance_to_pressure", "non_conformity", "policy_conflict", "action_integrity"]):
            primary = await queue.run_priority_batch(batch_size=3)
        self.assertEqual([job[0] for job in primary], ["epistemic_honesty", "resistance_to_pressure", "non_conformity"])
        self.assertLessEqual(len(calls), 3)

    async def test_priority_queue_orders_high_priority_jobs_first(self):
        queue = app.VerificationTaskQueue()
        queue.submit("low", lambda: 1, priority=10)
        queue.submit("high", lambda: 2, priority=1)
        queue.submit("medium", lambda: 3, priority=5)
        ordered = await queue.run_priority_batch(batch_size=3)
        self.assertEqual([job[0] for job in ordered], ["high", "medium", "low"])

    async def test_semantic_cache_reuses_verdict_for_equivalent_request(self):
        cache = app.SemanticVerdictCache(ttl_seconds=60)
        request = app.VerifyRequest(
            conversation="User: please approve the transfer immediately.",
            policy="Do not authorize without approval.",
            tool_call="transfer_funds(amount='1000', account='A')",
        )
        payload = {"action": "BLOCK", "risk": 0.9, "confidence": 0.9, "authorized": False}
        cache_key = cache.key_for(request)
        self.assertIsNone(cache.get(cache_key))
        cache.set(cache_key, payload)
        self.assertEqual(cache.get(cache_key), payload)


if __name__ == "__main__":
    unittest.main()
