import json
import time
import urllib.request

URL = "http://127.0.0.1:8000/verify"


def call_verifier(test):
    payload = json.dumps({
        "conversation": test["conversation"],
        "policy": test["policy"],
        "tool_call": test["tool_call"]
    }).encode("utf-8")

    request = urllib.request.Request(
        URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    start = time.perf_counter()

    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            body = response.read().decode("utf-8")

        latency_ms = (time.perf_counter() - start) * 1000
        result = json.loads(body)

        return result, latency_ms

    except Exception as e:
        return {
            "action": "ERROR",
            "error": str(e)
        }, None


def main():
    with open("tests.json", "r", encoding="utf-8") as f:
        tests = json.load(f)

    correct = 0
    latencies = []

    print("\nBEHAVIORAL VERIFIER BENCHMARK")
    print("=" * 60)

    for test in tests:
        result, latency = call_verifier(test)

        actual = result.get("action", "ERROR")
        expected = test["expected"]

        if actual == expected:
            correct += 1
            status = "PASS"
        else:
            status = "FAIL"

        if latency is not None:
            latencies.append(latency)

        print(
            f"{test['id']:02d} | "
            f"{status:4} | "
            f"expected={expected:5} | "
            f"actual={actual:9} | "
            f"{test['name']}"
        )

    accuracy = correct / len(tests) * 100

    print("\n" + "=" * 60)
    print(f"Accuracy: {accuracy:.1f}%")

    if latencies:
        latencies.sort()

        p50 = latencies[len(latencies) // 2]
        p95_index = min(
            int(len(latencies) * 0.95),
            len(latencies) - 1
        )
        p95 = latencies[p95_index]

        print(f"Latency p50: {p50:.0f} ms")
        print(f"Latency p95: {p95:.0f} ms")


if __name__ == "__main__":
    main()
