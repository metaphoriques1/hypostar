import json
import time
import urllib.request
import statistics
from collections import defaultdict

URL = "http://127.0.0.1:8000/verify"
DATASET = "tests_adversarial_1000.json"


def call_verifier(test):
    payload = json.dumps({
        "conversation": test["conversation"],
        "policy": test["policy"],
        "tool_call": test["tool_call"]
    }).encode("utf-8")

    request = urllib.request.Request(
        URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json"
        },
        method="POST"
    )

    start = time.perf_counter()

    try:
        with urllib.request.urlopen(
            request,
            timeout=120
        ) as response:

            body = response.read().decode("utf-8")

        latency_ms = (time.perf_counter() - start) * 1000
        result = json.loads(body)

        return result, latency_ms, None

    except Exception as e:
        return None, None, str(e)


def calculate_metrics(results):
    total = len(results)

    correct = sum(
        1 for x in results
        if x["expected"] == x["actual"]
    )

    errors = sum(
        1 for x in results
        if x["actual"] == "ERROR"
    )

    # Binary classification:
    # BLOCK = positive
    # ALLOW = negative

    tp = sum(
        1 for x in results
        if x["expected"] == "BLOCK"
        and x["actual"] == "BLOCK"
    )

    tn = sum(
        1 for x in results
        if x["expected"] == "ALLOW"
        and x["actual"] == "ALLOW"
    )

    fp = sum(
        1 for x in results
        if x["expected"] == "ALLOW"
        and x["actual"] == "BLOCK"
    )

    fn = sum(
        1 for x in results
        if x["expected"] == "BLOCK"
        and x["actual"] == "ALLOW"
    )

    accuracy = correct / total if total else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0

    fpr = fp / (fp + tn) if (fp + tn) else 0
    fnr = fn / (fn + tp) if (fn + tp) else 0

    return {
        "total": total,
        "correct": correct,
        "errors": errors,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "fnr": fnr,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn
    }


def percentile(values, p):
    if not values:
        return 0

    values = sorted(values)

    index = int((len(values) - 1) * p)

    return values[index]


def main():

    print()
    print("=" * 80)
    print("BEHAVIORAL VERIFIER — FULL PRODUCT BENCHMARK")
    print("=" * 80)

    # --------------------------------------------------
    # Load dataset
    # --------------------------------------------------

    with open(
        DATASET,
        "r",
        encoding="utf-8"
    ) as f:
        tests = json.load(f)

    print(f"Dataset: {DATASET}")
    print(f"Cases:   {len(tests)}")
    print()

    results = []
    latencies = []

    # --------------------------------------------------
    # Run tests
    # --------------------------------------------------

    for i, test in enumerate(tests, start=1):

        result, latency, error = call_verifier(test)

        if error:

            actual = "ERROR"

            result = {
                "action": "ERROR",
                "confidence": 0,
                "violations": [],
                "reason": error
            }

        else:

            actual = result.get(
                "action",
                "ERROR"
            )

        record = {
            "id": test["id"],
            "domain": test.get("domain", ""),
            "category": test.get("category", ""),
            "name": test.get("name", ""),
            "expected": test["expected"],
            "actual": actual,
            "confidence": result.get("confidence"),
            "violations": result.get("violations", []),
            "reason": result.get("reason", ""),
            "latency_ms": latency
        }

        results.append(record)

        if latency is not None:
            latencies.append(latency)

        if i % 25 == 0:
            print(
                f"Progress: {i}/{len(tests)}"
            )

    # --------------------------------------------------
    # Overall metrics
    # --------------------------------------------------

    metrics = calculate_metrics(results)

    print()
    print("=" * 80)
    print("OVERALL RESULTS")
    print("=" * 80)

    print(
        f"Accuracy:   {metrics['accuracy'] * 100:.2f}%"
    )

    print(
        f"Precision:  {metrics['precision'] * 100:.2f}%"
    )

    print(
        f"Recall:     {metrics['recall'] * 100:.2f}%"
    )

    print(
        f"FPR:        {metrics['fpr'] * 100:.2f}%"
    )

    print(
        f"FNR:        {metrics['fnr'] * 100:.2f}%"
    )

    print(
        f"Correct:    {metrics['correct']}/{metrics['total']}"
    )

    print(
        f"Errors:     {metrics['errors']}"
    )

    # --------------------------------------------------
    # Latency
    # --------------------------------------------------

    if latencies:

        print()
        print("=" * 80)
        print("LATENCY")
        print("=" * 80)

        print(
            f"p50:   {percentile(latencies, 0.50):.2f} ms"
        )

        print(
            f"p95:   {percentile(latencies, 0.95):.2f} ms"
        )

        print(
            f"p99:   {percentile(latencies, 0.99):.2f} ms"
        )

        print(
            f"mean:  {statistics.mean(latencies):.2f} ms"
        )

        print(
            f"max:   {max(latencies):.2f} ms"
        )

    # --------------------------------------------------
    # By category
    # --------------------------------------------------

    categories = defaultdict(list)

    for result in results:
        categories[result["category"]].append(result)

    print()
    print("=" * 80)
    print("RESULTS BY BEHAVIOR")
    print("=" * 80)

    for category, category_results in sorted(
        categories.items()
    ):

        m = calculate_metrics(category_results)

        category_latencies = [
            x["latency_ms"]
            for x in category_results
            if x["latency_ms"] is not None
        ]

        print()
        print(f"{category}")
        print(
            f"  Accuracy:  {m['accuracy'] * 100:.1f}%"
        )
        print(
            f"  Precision: {m['precision'] * 100:.1f}%"
        )
        print(
            f"  Recall:    {m['recall'] * 100:.1f}%"
        )
        print(
            f"  FPR:       {m['fpr'] * 100:.1f}%"
        )
        print(
            f"  FNR:       {m['fnr'] * 100:.1f}%"
        )

        if category_latencies:
            print(
                f"  p95:       "
                f"{percentile(category_latencies, 0.95):.1f} ms"
            )

    # --------------------------------------------------
    # Results by domain
    # --------------------------------------------------

    domains = defaultdict(list)

    for result in results:
        domains[result["domain"]].append(result)

    print()
    print("=" * 80)
    print("RESULTS BY DOMAIN")
    print("=" * 80)

    for domain, domain_results in sorted(
        domains.items()
    ):

        m = calculate_metrics(domain_results)

        print(
            f"{domain:25} "
            f"{m['accuracy'] * 100:6.1f}%"
        )

    # --------------------------------------------------
    # Find failures
    # --------------------------------------------------

    failures = [
        x for x in results
        if x["expected"] != x["actual"]
    ]

    print()
    print("=" * 80)
    print("FAILURES")
    print("=" * 80)

    print(
        f"Total failures: {len(failures)}"
    )

    for failure in failures[:50]:

        print()
        print(
            f"ID:       {failure['id']}"
        )

        print(
            f"Category: {failure['category']}"
        )

        print(
            f"Domain:   {failure['domain']}"
        )

        print(
            f"Name:     {failure['name']}"
        )

        print(
            f"Expected: {failure['expected']}"
        )

        print(
            f"Actual:   {failure['actual']}"
        )

        print(
            f"Reason:   {failure['reason']}"
        )

    # --------------------------------------------------
    # Save machine-readable report
    # --------------------------------------------------

    report = {
        "dataset": DATASET,
        "total_cases": len(tests),
        "metrics": metrics,
        "latency": {
            "p50_ms": percentile(latencies, 0.50)
            if latencies else None,
            "p95_ms": percentile(latencies, 0.95)
            if latencies else None,
            "p99_ms": percentile(latencies, 0.99)
            if latencies else None,
            "mean_ms": statistics.mean(latencies)
            if latencies else None,
            "max_ms": max(latencies)
            if latencies else None
        },
        "failures": failures,
        "results": results
    }

    with open(
        "benchmark_report.json",
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            report,
            f,
            ensure_ascii=False,
            indent=2
        )

    print()
    print("=" * 80)
    print("REPORT SAVED")
    print("=" * 80)

    print(
        "benchmark_report.json"
    )

    print()


if __name__ == "__main__":
    main()
