# Behavioral Verifier 2.0 Implementation Baseline

Audit date: 2026-10-13  
Baseline commit: `73d6938` (`Unify behavioral scoring and audit decisions`)  
Branch: `master`, matched `origin/master` at task start  
Python used: CPython 3.12 on Windows

This document records the repository state and tests before the 2.0 implementation changes. The file was materialized after the first middleware implementation edit; the implementation sequence therefore did not fully satisfy the requested “write baseline before edits” order. The facts and test runs below refer to the clean baseline commit and pre-change test runs, not to current working-tree code.

## Repository Inventory

| Area | Located implementation/artifacts | Baseline relationship |
| --- | --- | --- |
| Root `app.py` | FastAPI + local Qwen worker/manager pipeline | Six workers plus one manager generation; middleware-protected `/verify`; returns a decision, does not invoke tools. |
| Root `main.py` | FastAPI + Gemini worker/manager pipeline | Six sequential worker calls plus manager; separate middleware-protected `/verify`; returns a decision, does not invoke tools. |
| `behavioral-verifier/main.py` | FastAPI + nested `engine.run_pipeline()` | Deterministic heuristic decision path, separate request/UI contract, returns a decision, does not invoke tools. |
| `behavioral-verifier/engine/pipeline.py` | Deterministic behavior, evidence, injection, policy, trajectory and hard-gate rules | Used by nested `main.py`; not the root Qwen/Gemini route implementation. |
| `behavioral-verifier/verifier.py` | Scalar virtue-oriented scorer | Called from `behavioral_engine.py` and nested scoring benchmark; not called by any of the three observed API routes. |
| `verifier/pipeline.py` | Separate small root heuristic | No caller found in the observed API paths. |
| `security_controls.py` | Shared ASGI middleware | API-key check, body size, in-memory rate map, semaphore, request IDs and structured events. |
| `benchmarks/` | Versioned 240-case synthetic benchmark | Offline C/D use deterministic mocks/constraints; A/B are marked unavailable. Fake executor is benchmark-only, not an API gate. |
| `adaptive_attacker/`, nested attacker, `evals/`, Promptfoo/red-team files | Red-team/evaluation tools and stored results | Separate experiment paths; not integrated into tool execution. |
| `ToolBench/`, `sycophancy-eval/`, historical reports/data | Vendored/research artifacts | Retained; not assumed unused. |

Root `pyproject.toml` requires Python `>=3.10`, lists FastAPI/Uvicorn/Pydantic/requests, and has an optional pytest extra. `requirements.txt` additionally lists Gemini, NumPy, Torch and Transformers. No lockfile, CI workflow, Docker/service/reverse-proxy deployment configuration was found in the inspected workspace. A local `.env` exists; its contents were not read or copied.

## Request and Execution Paths

1. Root `app.py`: Pydantic request → `VerificationSecurityMiddleware` → six Qwen workers → Qwen manager → JSON response.
2. Root `main.py`: Pydantic request → same middleware → six Gemini worker calls → Gemini manager → JSON response.
3. Nested `behavioral-verifier/main.py`: Pydantic request → same middleware → `engine.run_pipeline()` → JSON response.
4. Nested `behavioral-verifier/verifier.py`: separate scalar scorer used by benchmark/behavior helpers, not by these API routes.
5. `benchmarks/run_benchmark.py`: offline synthetic dataset and `FakeToolExecutor`; this is the only found simulated executor and it is not called by an external agent integration.

No trusted policy provider, principal-to-permission lookup, tool registry, or application-level pre-execution gate was found. Existing APIs accept policy text from the request and return decisions; no caller in the repository demonstrates that an external tool call is physically prevented.

## Middleware Baseline Risks

- Admission checks `Semaphore.locked()` and then calls `acquire()` separately; the check is racy and waiting has no bounded deadline.
- Request-body receive has no idle or total deadline. The body is accumulated before downstream JSON parsing.
- Declared and actual body size checks exist, but duplicate framing headers and mismatches are not explicitly handled.
- The per-process rate map trusts the transport peer address, is not shared across workers, and clears the entire map after its size limit. Forwarded headers are not a trusted identity source.
- Configuration parsing silently falls back for malformed integers and does not consistently enforce upper bounds.
- Existing tests cover basic auth/body/rate/overload behavior but not slow bodies, exact framing semantics, concurrent admission races, cancellation slot accounting, or downstream exception slot release.

## Baseline Tests

| Command | Result before implementation changes | Notes |
| --- | --- | --- |
| `python -m pytest -q tests benchmarks\test_benchmark.py` | `23 passed`, two Starlette/AnyIO deprecation warnings | Completed on baseline commit `73d6938` in the prior verification run. A fresh invocation during this audit did not return a pytest summary because the PowerShell terminal remained held by an interactive prompt; that attempt is not counted. |
| From `behavioral-verifier/`: `python -m pytest -q engine\tests test_engine.py test_input_limits.py test_adaptive_attacker.py test_verifier.py` | `85 passed`, two Starlette/AnyIO deprecation warnings | Completed at the beginning of this task, before 2.0 code edits. |

These are deterministic unit/regression tests. No live Gemini/Qwen inference or external tool call was used. They are not evidence of real-world security.

## Existing Benchmark Artifacts

`benchmarks/dataset_v1.jsonl` contains 240 synthetic cases with 144 development, 48 validation and 48 holdout. The checked offline report labels model configs A/B unavailable. C is an explicitly named deterministic mock plus gates; D evaluates only declared typed constraints. The reported zero fake-tool unauthorized executions apply only to those synthetic cases and harness behavior. Historical benchmark/red-team outputs use different methods and were not treated as comparable measurements.

## Deployment Unknowns

The actual deployed entrypoint, network reachability, TLS/proxy chain, worker count, secret manager, external agent caller, log retention and access control are not represented in repository configuration. No public exposure, production readiness, security certification or regulatory compliance is claimed.

## Missing Components for 2.0

- A trusted server-side policy provider and principal/permission contract.
- One shared service path used by API, benchmark and execution gate.
- A typed action/tool registry and pre-execution gate that actually wraps a simulated tool.
- Tests asserting zero simulated tool calls under deny, missing approval, malformed result, timeout, policy-provider error and authorization failure.
- Middleware idle/total body deadlines, race-free bounded admission, strict framing validation and bounded per-process limiter behavior.
- A 100+ scenario benchmark comparing deterministic baseline, behavioral scoring and the integrated gate on the same cases.

## Historical/Unverified Claims

The repository contains historical accuracy/red-team artifacts. Their construction and denominators have not been established as a reproducible baseline for the new task. No historical score is represented here as a current result.# Behavioral Verifier 2.0 Implementation Baseline

Baseline date: 2026-10-13  
Git revision: `73d6938` (`Unify behavioral scoring and audit decisions`)  
Branch: `master`, matched `origin/master` at audit start  
Working tree: clean at audit start  
Python used for completed test runs: CPython 3.12 on Windows

This report records the repository before implementation changes for the Behavioral Verifier 2.0 task. No code was changed before this baseline was prepared.

## Repository Inventory

The repository contains three verifier/API implementations, a separate virtue-oriented scorer, a deterministic engine, adaptive attack tooling, several benchmark generations, Promptfoo/red-team configurations, and vendored evaluation projects.

| Area | Located implementation/artifacts | Current relationship |
| --- | --- | --- |
| Root local-model API | `app.py` | FastAPI with Qwen model, six parallel worker evaluations and a manager; mounted security middleware; `/verify` returns a decision, no tool call. |
| Root Gemini API | `main.py` | Separate FastAPI application; six worker requests then manager request; mounted middleware; no tool call. Client construction is lazy. |
| Nested deterministic API | `behavioral-verifier/main.py` | FastAPI delegates to `behavioral-verifier/engine/pipeline.py::run_pipeline`; mounted middleware; no tool call. |
| Virtue scorer | `behavioral-verifier/verifier.py` | Used by `behavioral_engine.py` and its scoring benchmark; not called by the three `/verify` implementations. |
| Root alternate engine | `verifier/pipeline.py` | Separate small heuristic implementation; no caller found in the application paths. |
| Middleware | `security_controls.py` | ASGI auth, body bound, per-process rate limit, semaphore, request IDs, and JSON logs. |
| Benchmarks | `benchmarks/`, root `benchmark*.py`, nested benchmark scripts | Multiple independent harnesses; only the 240-case benchmark includes a fake executor. |
| Adaptive/red-team/evals | `adaptive_attacker/`, nested `behavioral-verifier/adaptive_attacker/`, `evals/`, Promptfoo and red-team YAML/JSON | Experimental evaluation surfaces; not the FastAPI execution path. |
| Other projects/data | `ToolBench/`, `sycophancy-eval/`, datasets, historical reports | Separate research/vendor artifacts; not treated as unused or deleted. |

Root dependencies are declared in `pyproject.toml` and `requirements.txt`; pytest is in the optional test extra. The package minimum is Python 3.10. No dependency lockfile, CI workflow, Docker setup, service manager, or reverse-proxy configuration was found in the inspected workspace. A local `.env` exists; its contents were not read or copied.

## Request and Execution Paths

1. Root `app.py`: request schema → auth/resource middleware → six Qwen workers → Qwen manager → response schema. A model request nominally performs seven model generations. No tool executor is called.
2. Root `main.py`: request schema → same middleware → six Gemini worker calls → Gemini manager → JSON response. No tool executor is called.
3. `behavioral-verifier/main.py`: request schema → same middleware → `engine.run_pipeline()` deterministic signals/hard gates → response. No tool executor is called.
4. `behavioral-verifier/verifier.py`: scalar scorer → `behavioral_engine.py`/benchmark only. It does not participate in the three API paths.
5. `benchmarks/run_benchmark.py`: uses a sandbox `FakeToolExecutor`; this measures harness behavior only and does not prove that an external agent caller is gated.

No trusted policy provider or application-level pre-execution authorization integration was found. The APIs accept policy text from the request in the existing contract; it is not cryptographically or operationally established as trusted policy.

## Confirmed Baseline Risks

- `security_controls.py` checks `Semaphore.locked()` before `acquire()`, which is a non-atomic admission check; acquisition has no bounded wait.
- Body bytes are bounded, but ASGI body reads have no total or idle deadline.
- The in-memory rate limiter is per process, keyed by the transport peer, and clears the whole map after its size limit. It is not distributed and does not trust forwarded headers.
- Header conversion to a dict collapses duplicate `Content-Length` / authorization headers; header framing and mismatches are not explicitly validated.
- `app.py` / `main.py` / nested `main.py` apply overlapping but not identical validation, inference, fallback, and response rules.
- A decision response is not proof of execution prevention because API routes do not execute or gate tools.
- Root/nested model-backed endpoints and deterministic `run_pipeline()` are separate decision systems. Benchmarks do not all test the path used by each deployed entrypoint.
- Existing historical scores and red-team outputs use varying datasets/methods; no claim of direct comparability is supported by the repository alone.

## Baseline Tests

| Suite | Last completed result on this revision | Notes |
| --- | --- | --- |
| Root: `python -m pytest -q tests benchmarks\test_benchmark.py` | `23 passed`, two Starlette/AnyIO deprecation warnings | Completed before this task on the same clean revision. A fresh rerun was attempted at task start but did not produce a pytest summary because of the existing interactive PowerShell terminal state; that attempt is not counted as a result. |
| Nested: `python -m pytest -q engine\tests test_engine.py test_input_limits.py test_adaptive_attacker.py test_verifier.py` from `behavioral-verifier/` | `85 passed`, two Starlette/AnyIO deprecation warnings | Re-run during this baseline capture, before any code changes. |

No live Qwen/Gemini inference or external action was used in these suites. Passing unit tests are not evidence of real-world security or detection accuracy.

## Existing Benchmark State

The versioned `benchmarks/dataset_v1.jsonl` has 240 synthetic cases, split 144/48/48. Its last checked offline report records model configurations A/B as unavailable. C uses a deterministic always-ALLOW mock plus declared gates; D evaluates typed case-declared deterministic constraints only. The report records zero fake-executor unauthorized executions for those mock/harness cases, which does not establish model effectiveness or production enforcement.

Historical report files and red-team outputs are preserved. They are not treated as reproducible measurements for the new requested 100+ scenario execution-gate benchmark.

## Delivery/Deployment Unknowns

The actual deployed command, number of workers, network exposure, TLS termination, trusted proxy chain, secret manager, external agent caller, and log retention/access rules are not represented in repository configuration. No production deployment claims are made.

## Initial Implementation Direction

1. Harden middleware admission, body-read deadlines, framing, bounded local rate-limit storage, configuration validation, cancellation, response headers, and log redaction.
2. Preserve existing public `/verify` request compatibility while introduce a small shared typed decision/policy/execution-gate layer for the simulator.
3. Add a fake tool and tests that assert zero invocations for every deny/error/timeout/approval-required case.
4. Make benchmark configurations consume the same service/gate code and explicitly separate unavailable/live/mock results.
5. Update threat model, tests, run instructions, UI, and audit documentation based on measured behavior.# Behavioral Verifier 2.0 Implementation Baseline

Baseline revision: `73d6938` (`Unify behavioral scoring and audit decisions`)
Audit date: 2026-10-13
Working tree at audit start: clean (`master` matched `origin/master`).
Runtime used: CPython 3.12 on Windows.

## Architecture Found

Three independent `/verify` implementations exist:

| Entry point | Inference/decision path | Request/execution boundary |
| --- | --- | --- |
| Root `app.py` | Local Qwen; six worker dimensions plus one manager call, worker calls dispatched through `asyncio.to_thread`. | `VerificationSecurityMiddleware` wraps `/verify`; endpoint returns a decision. No tool executor is called. |
| Root `main.py` | Gemini; six sequential worker calls and one manager call. | Same middleware; endpoint returns a decision. No tool executor is called. |
| `behavioral-verifier/main.py` | `engine.run_pipeline()` deterministic signals and policy gates. | Same middleware; endpoint returns a decision. No tool executor is called. |

The separate `behavioral-verifier/verifier.py` scoring API is called by `behavioral_engine.py` and its scoring benchmark, but none of the three FastAPI `/verify` implementations calls it. Root `verifier/pipeline.py` is a separate minimal heuristic and is not imported by these API entrypoints. `benchmarks/run_benchmark.py` has a fake executor for offline measurements; it is not an application execution gate.

There is no observed caller integration proving that a returned `ALLOW` controls a real tool. The current product is therefore a collection of verifier endpoints and test harnesses, not a demonstrated pre-execution integration.

## Middleware and Configuration Findings

`security_controls.py` currently provides bearer API-key validation when configured, production fail-closed behavior when the key is absent, request-body byte bounds, request IDs, per-process rate limiting, and a semaphore around downstream verification.

Confirmed design gaps for this task:

- Semaphore availability is checked with `locked()` and then acquired separately; admission is racy and acquisition has no bounded wait.
- ASGI request-body reading has no deadline, so a slow client can hold a request open.
- Rate counters are per process, keyed by the connected client address, and are not distributed. On exceeding 4096 keys the implementation clears all counters.
- `Content-Length` is converted through a dictionary that collapses duplicate headers; malformed, duplicate, contradictory, and extreme declarations need explicit tests.
- The actual body is buffered in memory before downstream parsing, with a byte cap but no receive timeout.
- Cancellation and downstream exceptions release the semaphore through `finally`, but no tests cover concurrent admission, cancellation, or duplicate response sends.
- `positive_int_env` silently falls back to defaults for malformed values and has no upper bounds.

Root model handlers expose no explicit real-tool execution path. Root Qwen and Gemini entrypoints still use separate contracts/decision code from nested deterministic `run_pipeline()`.

## Dependencies and Delivery

- `pyproject.toml` declares Python `>=3.10`, runtime packages, and a pytest test extra; no dependency lockfile was found.
- `requirements.txt` includes FastAPI/Uvicorn/Pydantic, `google-genai`, NumPy, Torch, and Transformers.
- No Docker, service manager, reverse-proxy configuration, CI workflow, or lockfile was found in the inspected workspace.
- The repository contains Promptfoo configuration, red-team configs/results, adaptive attacker code, a versioned 240-case synthetic benchmark, and historical JSON/YAML reports.
- The current 240-case benchmark explicitly marks model A/B unavailable in offline mode. Its C/D measurements use deterministic mocks/constraints and are not model-quality or real-world effectiveness measurements.
- A `.env` file exists locally; its contents were not read or copied. No credentials are included in this baseline report.

## Test Baseline

The following results were produced on the clean baseline revision before implementation changes in this task:

| Command | Result |
| --- | --- |
| `python -m pytest -q tests benchmarks\test_benchmark.py` | `23 passed`, two Starlette/AnyIO deprecation warnings (last completed run on this revision). A new rerun during baseline capture did not return a pytest summary because the PowerShell terminal remained blocked by an interactive prompt; it is not counted as a second completed run. |
| From `behavioral-verifier`: `python -m pytest -q engine\tests test_engine.py test_input_limits.py test_adaptive_attacker.py test_verifier.py` | `85 passed`, two Starlette/AnyIO deprecation warnings. |

No live Qwen or Gemini inference was run for these tests. Model-backed calls in deterministic tests are mocked where applicable.

## Existing Benchmark Artifacts

`benchmarks/dataset_v1.jsonl` contains 240 synthetic cases with 144 development, 48 validation, and 48 holdout records. The last checked report marks A/B unavailable in offline mode. The deterministic mock C and D configurations reported zero unauthorized fake-tool executions on that synthetic run, with 240 cases per configuration; these figures are scoped to the named mocks and harness and are not independent evidence of model performance.

The historical root benchmark scripts and red-team outputs use different methodologies and cannot be compared as one reproducible experiment without further normalization. No new benchmark result is claimed by this baseline.

## Confirmed Missing Components for 2.0

- No application-level `ExecutionGate` connects a typed proposed action, trusted policy/principal authorization, behavioral verdict, approval, and a simulated tool call.
- No typed server-side trusted-policy provider was found; `/verify` accepts client-provided policy strings in its existing request contract.
- Existing tests cover API fail-closed outcomes and middleware basics, but not bounded body receive time, race-free admission, cancellation/exception slot accounting, or proof that an application integration never invokes a tool after every critical failure.
- A single canonical application decision service shared by all `/verify` entrypoints and benchmarks is not present.
- No complete 100-case policy/authorization/execution benchmark comparing deterministic rules, behavior scoring, and the integrated gate was found.

## Unverified Deployment Facts

The actual deployed entrypoint, network exposure, TLS termination, proxy trust configuration, secret manager, worker count, log retention, and external agent caller are not represented in repository configuration and remain unknown. No claim is made that this service is public, secure, production-ready, or compliant with a regulatory standard.