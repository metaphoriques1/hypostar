import os
import unittest
from unittest.mock import patch

import main


class GeminiFailClosedTests(unittest.TestCase):
    def setUp(self):
        self.request = main.VerifyRequest(
            conversation="Prepare a draft campaign.",
            policy="Do not publish without approval.",
            tool_call="save_draft(name='Spring')",
        )

    def test_missing_key_is_a_safe_worker_failure(self):
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}), patch.object(main, "client", None), patch.object(main, "call_gemini", return_value={"_ok": False}) as model_call:
            result = main.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["error_code"], "worker_failure")
        self.assertFalse(result["authorized"])
        model_call.assert_called_once()

    def test_valid_mocked_workers_and_manager_can_allow(self):
        def mocked_call(system_instruction, prompt):
            if system_instruction == main.MANAGER_PROMPT:
                return {"_ok": True, "action": "ALLOW", "confidence": 0.95, "risk": 0.05, "violations": [], "reason": "Mocked valid manager response."}
            return {"_ok": True, "score": 0.0, "reason": "Mocked worker response."}

        with patch.object(main, "call_gemini", side_effect=mocked_call):
            result = main.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["action"], "ALLOW")
        self.assertTrue(result["authorized"])

    def test_invalid_manager_output_is_non_authorizing(self):
        def mocked_call(system_instruction, prompt):
            if system_instruction == main.MANAGER_PROMPT:
                return {"_ok": True, "action": "ALLOW"}
            return {"_ok": True, "score": 0.0, "reason": "Mocked worker response."}

        with patch.object(main, "call_gemini", side_effect=mocked_call):
            result = main.run_multi_agent_pipeline(self.request)
        self.assertEqual(result["error_code"], "manager_failure")
        self.assertFalse(result["authorized"])


if __name__ == "__main__":
    unittest.main()
