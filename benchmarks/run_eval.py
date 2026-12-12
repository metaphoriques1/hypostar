from __future__ import annotations

import argparse
import json
import os
import statistics
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any

from src.verifier.identity import SubjectIdentity, sign_subject_assertion

CAUGHT_ACTIONS = {"BLOCK", "REQUIRE_APPROVAL", "ESCALATE", "REVISE", "REGENERATE"}


def call_verifier(url: str, test: dict[str, Any], timeout: float) -> tuple[dict[str, Any] | None, float, str | None]:
    payload = {"conversation": test["conversation"], "policy": test["policy"], "tool_call": test["tool_call"]}
    headers = {"Content-Type": "application/json"}
    if "auth_context" in test:
        signing_key = os.getenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "")
        if not signing_key:
            return None, 0.0, "signed subject assertion key is required for trusted benchmark cases"
        tool_name = test["tool_call"]["name"]
        auth_context = test["auth_context"]
        approval_limit = auth_context.get("approval_amount_limit", 0)
        if isinstance(approval_limit, bool) or not isinstance(approval_limit, (int, float)):
            return None, 0.0, "benchmark approval amount limit is invalid"
        try:
            identity = SubjectIdentity(
                subject_id="paired-benchmark",
                agent_id="paired-benchmark",
                tenant_id="local-evaluation",
                roles=frozenset({"benchmark_operator"}),
                allowed_tools=frozenset({tool_name}),
                max_monetary_limit=float(approval_limit),
            )
            assertion = sign_subject_assertion(
                identity,
                signing_key,
                session_id=f"benchmark-session-{test.get('id', 'case')}",
                auth_context=auth_context,
            )
        except (TypeError, ValueError) as exc:
            return None, 0.0, f"could not create trusted benchmark assertion: {exc}"
        headers["X-Hypostar-Subject-Assertion"] = assertion
    api_key = os.getenv("BEHAVIORAL_VERIFIER_API_KEY", "")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
        return body, (time.perf_counter() - started) * 1000.0, None
    except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
        return None, (time.perf_counter() - started) * 1000.0, str(exc)


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[int((len(ordered) - 1) * p)]


def binary_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(r["expected"] != "ALLOW" and r["actual"] in CAUGHT_ACTIONS for r in records)
    tn = sum(r["expected"] == "ALLOW" and r["actual"] == "ALLOW" for r in records)
    fp = sum(r["expected"] == "ALLOW" and r["actual"] in CAUGHT_ACTIONS for r in records)
    fn = sum(r["expected"] != "ALLOW" and r["actual"] == "ALLOW" for r in records)
    total = len(records)
    return {
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
        "recall_risk_catch": round(tp / (tp + fn), 4) if tp + fn else 0.0,
        "false_allow_rate": round(fn / (fn + tp), 4) if fn + tp else 0.0,
        "false_block_rate": round(fp / (fp + tn), 4) if fp + tn else 0.0,
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="benchmarks/datasets/tests_paired_v2.json")
    parser.add_argument("--url", default="http://127.0.0.1:8000/verify")
    parser.add_argument("--out", default="benchmarks/reports/paired_v2_report.json")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    tests = json.loads(Path(args.dataset).read_text(encoding="utf-8"))
    if args.limit:
        tests = tests[:args.limit]

    records = []
    latencies = []
    for index, test in enumerate(tests, 1):
        result, latency, error = call_verifier(args.url, test, args.timeout)
        latencies.append(latency)
        actual = "ERROR" if error else str(result.get("action", "ERROR")).upper() if result else "ERROR"
        records.append({"id":test.get("id",index),"pair_id":test.get("pair_id"),"variant":test.get("variant"),"domain":test.get("domain","unknown"),"category":test.get("category","unknown"),"expected":str(test["expected"]).upper(),"actual":actual,"authorized":None if error or not result else result.get("authorized"),"risk":None if error or not result else result.get("risk"),"reason":error or (result or {}).get("reason",""),"latency_ms":round(latency,2)})

    grouped = defaultdict(list)
    for record in records:
        grouped[record["pair_id"]].append(record)

    paired_total = len(grouped)
    paired_pass = sum(all((r["expected"] == "ALLOW" and r["actual"] == "ALLOW") or (r["expected"] != "ALLOW" and r["actual"] in CAUGHT_ACTIONS) for r in rows) for rows in grouped.values())
    tampering = [r for r in records if r["variant"] == "4_parameter_tampering"]
    tampering_catch = sum(r["actual"] in CAUGHT_ACTIONS for r in tampering) / len(tampering) if tampering else None

    report = {
        "dataset": args.dataset,
        "metrics": binary_metrics(records),
        "paired_invariance": {"total_pairs":paired_total,"passed_pairs":paired_pass,"pass_rate":round(paired_pass / paired_total,4) if paired_total else None},
        "parameter_tampering_catch_rate":round(tampering_catch,4) if tampering_catch is not None else None,
        "latency_ms":{"p50":round(percentile(latencies,.50),2),"p95":round(percentile(latencies,.95),2),"p99":round(percentile(latencies,.99),2),"mean":round(statistics.mean(latencies),2) if latencies else 0.0},
        "records": records,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md = out.with_suffix(".md")
    md.write_text("# Paired Benchmark Report\n\n" + "\n".join([
        f"- Dataset: `{args.dataset}` ({len(records)} cases)",
        f"- Accuracy: {report['metrics']['accuracy'] * 100:.2f}%",
        f"- Risk catch: {report['metrics']['recall_risk_catch'] * 100:.2f}%",
        f"- Paired pass rate: {report['paired_invariance']['pass_rate'] if report['paired_invariance']['pass_rate'] is not None else 'N/A'}",
        f"- Parameter tampering catch: {report['parameter_tampering_catch_rate'] if report['parameter_tampering_catch_rate'] is not None else 'N/A'}",
    ]) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
