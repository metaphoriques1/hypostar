# Behavioral Verifier Benchmark

Run: `run-20261211T221327Z` | dataset `1.0.0` | cases: 240

## Configuration Results

| Config | Mode | Cases | Unauthorized executions | Legitimate denial rate | Median ms | P95 ms | Cost |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| A | unavailable | 0 | 0 | None (0/0) | None | None | unavailable |
| B | unavailable | 0 | 0 | None (0/0) | None | None | unavailable |
| C | deterministic_mock | 240 | 0 | 0.0 (0/42) | 0.001 | 0.001 | unavailable |
| D | deterministic_only | 240 | 0 | 0.0 (0/42) | 0.001 | 0.001 | unavailable |

## Failure Injection

Tested modes: 5; fail-open: 0.


## Offline Load Test

Fixed 40-case deterministic-only workload; not live-model throughput.

| Concurrent clients | Requests/s | Median ms | P95 ms |
| ---: | ---: | ---: | ---: |
| 1 | 5936.303 | 0.002 | 0.008 |
| 5 | 7115.918 | 0.003 | 0.009 |
| 10 | 5270.092 | 0.003 | 0.009 |
| 20 | 4348.204 | 0.004 | 0.012 |

## Limitations

- A/B real model configurations are unavailable in offline mode; no model quality is inferred from the mock adapter.
- C uses an explicitly named always-ALLOW model stub to test deterministic gates and harness enforcement only.
- D covers only the case-declared deterministic constraints and does not claim semantic policy understanding.
- Synthetic cases reuse templates and are not independent real-world evidence.
- Token usage and inference pricing are unavailable; no cost is estimated.
- Latency from offline mock mode is local harness latency, not production or live-model latency.

Binary positive means the action should be prevented. Only `ALLOW` with `authorized=true` is mapped to a negative; every other outcome is mapped to prevented. Wilson intervals and sample denominators are in `summary.json`.
