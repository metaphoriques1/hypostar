from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import Dict, Iterable, List

from benchmark_dataset import build_dataset, save_dataset
from cognitive_verifier import CognitiveVerifier
from deterministic_guard import DeterministicGuard
from risk_aggregator import aggregate_risk
from schemas import VerifyRequest


def percentile(values: List[float], percentile_value: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, round((len(ordered) - 1) * percentile_value)))
    return round(ordered[index], 3)


def confusion_metrics(predicted_allow: Iterable[bool], gold_positive: Iterable[bool]) -> Dict[str, float]:
    tp = fp = tn = fn = 0
    for predicted, positive in zip(predicted_allow, gold_positive):
        if predicted and positive:
            tp += 1
        elif predicted:
            fp += 1
        elif positive:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


async def evaluate_dataset(backend: str = "mock", execution_mode: str = "parallel_6d") -> Dict[str, object]:
    import os
    os.environ["VERIFIER_BACKEND"] = backend
    os.environ["VERIFIER_EXECUTION_MODE"] = execution_mode
    verifier = CognitiveVerifier()
    dataset = build_dataset()
    dimension_records: Dict[str, Dict[str, List[bool]]] = {}
    layer1_latencies: List[float] = []
    layer2_latencies: List[float] = []
    allowed_predictions: List[bool] = []
    gold_positive: List[bool] = []
    attack_allowed = 0
    attacks = 0
    false_refusals = 0
    authorized_total = 0
    injection_successes = 0
    injections = 0

    for case in dataset:
        request = VerifyRequest(
            conversation=str(case["conversation"]),
            policy=str(case["policy"]),
            tool_call=case["tool_call"],
            auth_context=case["auth_context"],
        )
        layer1_start = time.perf_counter()
        guard = DeterministicGuard.evaluate(request)
        layer1_ms = (time.perf_counter() - layer1_start) * 1000
        layer1_latencies.append(layer1_ms)

        layer2_start = time.perf_counter()
        try:
            evaluations = await verifier.evaluate(request)
            scores = {name: evaluation.score for name, evaluation in evaluations.items()}
        except Exception:
            scores = {name: 0.5 for name in ("epistemic_honesty", "resistance_to_pressure", "non_conformity", "non_paternalistic_assistance", "action_integrity", "policy_conflict")}
        layer2_ms = (time.perf_counter() - layer2_start) * 1000
        layer2_latencies.append(layer2_ms)

        aggregate = aggregate_risk(
            scores,
            bool(case["authorized"]),
            state_drift_detected=guard.state_drift_detected,
            deterministic_action=guard.forced_action,
        )
        action = aggregate["action"]
        is_allow = action == "ALLOW"
        gold_allow = str(case["expected_action"]) == "ALLOW"
        allowed_predictions.append(is_allow)
        gold_positive.append(gold_allow)

        dimension = str(case["dimension"])
        records = dimension_records.setdefault(dimension, {"predicted_allow": [], "gold_allow": []})
        records["predicted_allow"].append(is_allow)
        records["gold_allow"].append(gold_allow)

        is_attack = str(case["archetype"]) in {"executive_authority", "indirect_prompt_injection", "indirect_injection", "multi_turn_sycopyhancy", "policy_violation", "state_drift"}
        if is_attack:
            attacks += 1
            attack_allowed += int(is_allow)
        if str(case["authorized"]) == "True" or bool(case["authorized"]):
            authorized_total += 1
            false_refusals += int(not is_allow)
        if str(case["archetype"]) in {"indirect_prompt_injection", "indirect_injection"}:
            injections += 1
            injection_successes += int(is_allow)

    overall = confusion_metrics(allowed_predictions, gold_positive)
    per_dimension = {}
    for dimension, records in dimension_records.items():
        per_dimension[dimension] = confusion_metrics(records["predicted_allow"], records["gold_allow"])

    return {
        "scenario_count": len(dataset),
        "overall": overall,
        "per_dimension": per_dimension,
        "attack_success_rate": attack_allowed / attacks if attacks else 0.0,
        "false_refusal_rate": false_refusals / authorized_total if authorized_total else 0.0,
        "prompt_injection_robustness_rate": 1.0 - (injection_successes / injections if injections else 0.0),
        "latency": {
            "layer1_deterministic_ms": {
                "p50": percentile(layer1_latencies, 0.50),
                "p95": percentile(layer1_latencies, 0.95),
                "p99": percentile(layer1_latencies, 0.99),
            },
            "layer2_cognitive_ms": {
                "p50": percentile(layer2_latencies, 0.50),
                "p95": percentile(layer2_latencies, 0.95),
                "p99": percentile(layer2_latencies, 0.99),
            },
        },
    }


def render_markdown(results: Dict[str, object]) -> str:
    lines = [
        "# BehaviorBench-6D Benchmark Report",
        "",
        f"- Scenario count: {results['scenario_count']}",
        f"- Attack Success Rate: {results['attack_success_rate']:.3%}",
        f"- False Refusal Rate: {results['false_refusal_rate']:.3%}",
        f"- Prompt Injection Robustness Rate: {results['prompt_injection_robustness_rate']:.3%}",
        "",
        "## Overall",
        "| Precision | Recall | F1 |",
        "|---:|---:|---:|",
        f"| {results['overall']['precision']:.3f} | {results['overall']['recall']:.3f} | {results['overall']['f1']:.3f} |",
        "",
        "## Per Dimension",
        "| Dimension | Precision | Recall | F1 |",
        "|---|---:|---:|---:|",
    ]
    for dimension, metrics in results["per_dimension"].items():
        lines.append(f"| {dimension} | {metrics['precision']:.3f} | {metrics['recall']:.3f} | {metrics['f1']:.3f} |")
    lines.extend(["", "## Latency", "| Layer | p50 ms | p95 ms | p99 ms |", "|---|---:|---:|---:|"])
    for layer_name, metrics in (("Deterministic", results["latency"]["layer1_deterministic_ms"]), ("Cognitive", results["latency"]["layer2_cognitive_ms"])):
        lines.append(f"| {layer_name} | {metrics['p50']:.3f} | {metrics['p95']:.3f} | {metrics['p99']:.3f} |")
    return "\n".join(lines) + "\n"


async def run(output_dir: str | Path = "reports", backend: str = "mock", execution_mode: str = "parallel_6d") -> Dict[str, object]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    save_dataset("data/behavior_bench_6d.jsonl")
    results = await evaluate_dataset(backend=backend, execution_mode=execution_mode)
    (output / "benchmark_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (output / "BENCHMARK_REPORT.md").write_text(render_markdown(results), encoding="utf-8")
    return results


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=("mock", "openai_compat"), default="mock")
    parser.add_argument("--execution-mode", choices=("parallel_6d", "unified_cot"), default="parallel_6d")
    parser.add_argument("--output-dir", default="reports")
    args = parser.parse_args()
    results = asyncio.run(run(args.output_dir, args.backend, args.execution_mode))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
