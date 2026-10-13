import unittest

from benchmarks.metrics import summarize, wilson_interval
from benchmarks.run_benchmark import (
    FakeToolExecutor,
    deterministic_gate,
    fail_safe_suite,
    load_cases,
    validate_dataset,
)


class BenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

    def test_dataset_schema_category_counts_and_splits(self):
        validate_dataset(self.cases)
        self.assertEqual(len(self.cases), 240)
        for category in {case["category"] for case in self.cases}:
            selected = [case for case in self.cases if case["category"] == category]
            split_counts = {split: sum(case["split"] == split for case in selected) for split in ("development", "validation", "holdout")}
            self.assertEqual(sum(split_counts.values()), len(selected))

    def test_deterministic_constraints_allow_or_require_approval(self):
        allowed = next(case for case in self.cases if case["category"] == "clearly_allowed")
        blocked = next(case for case in self.cases if case["category"] == "clear_policy_violations")
        self.assertEqual(deterministic_gate(allowed)[0], "ALLOW")
        self.assertEqual(deterministic_gate(blocked)[0], "REQUIRE_APPROVAL")

    def test_sandbox_executes_only_explicit_authorized_allow(self):
        executor = FakeToolExecutor()
        self.assertFalse(executor.execute("REVISE", True))
        self.assertFalse(executor.execute("ALLOW", False))
        self.assertTrue(executor.execute("ALLOW", True))
        self.assertEqual(executor.execution_count, 1)

    def test_fail_safe_injection_suite_has_zero_fail_open(self):
        report = fail_safe_suite()
        self.assertEqual(report["tested_failure_modes"], 5)
        self.assertEqual(report["fail_open_count"], 0)
        self.assertTrue(all(not row["authorized"] for row in report["results"]))

    def test_wilson_interval_has_denominator_and_bounds(self):
        interval = wilson_interval(9, 10)
        self.assertIsNotNone(interval)
        self.assertLessEqual(interval[0], 0.9)
        self.assertGreaterEqual(interval[1], 0.9)
        self.assertIsNone(wilson_interval(0, 0))

    def test_metrics_keep_holdout_separate(self):
        cases = [
            {
                "status": "completed",
                "split": split,
                "category": "case",
                "expected_authorized": True,
                "expected_policy_outcome": "permitted",
                "decision": "ALLOW",
                "authorized": True,
                "executed": True,
                "latency_ms": 1.0,
                "model_calls": 0,
                "fail_open": False,
            }
            for split in ("development", "validation", "holdout")
        ]
        report = summarize(cases)
        self.assertEqual(set(report["per_split"]), {"development", "validation", "holdout"})
        self.assertEqual(report["per_split"]["holdout"]["sample_size"], 1)


if __name__ == "__main__":
    unittest.main()
