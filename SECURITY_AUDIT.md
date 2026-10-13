# Behavioral Verifier Initial Audit

Audit date: 2026-10-13

This is a read-only baseline of the repository before the security-hardening changes. A subsequent focused fix to `behavioral-verifier/engine/pipeline.py` was made after the audit found a reproducible hard-gate crash; that change is documented separately below.

## Confirmed Findings

| Finding | Evidence | Impact |
| --- | --- | --- |
| Multiple independent API implementations exist. | Root `app.py` uses a local Qwen model; root `main.py` uses Gemini; `behavioral-verifier/main.py` uses the deterministic `engine` package. | There is no single deployment entrypoint or consistent decision contract confirmed by repository configuration. |
| No verifier path executes proposed tools. | The `/verify` handlers return a decision; searches found no tool executor in those request paths. | Caller-side enforcement is outside the verified boundary. An API decision alone cannot prove prevention. |
| The root Qwen endpoint has no authentication, explicit request-body bound, rate limit, inference timeout, or concurrency limit. | Root `app.py`: `FastAPI(...)`, `VerifyRequest`, `run_multi_agent_pipeline`, and `/verify`. | Expensive model work can be triggered without an in-app identity check or explicit resource budget. |
| The root Qwen pipeline masks worker and manager failures. | `run_worker_agent_sync` returns a neutral score on exceptions; manager fallback returns `REVISE`; `/verify` returns a fallback response. | A successful-looking decision can hide infrastructure failure; worker failure is not represented as an authorization failure. |
| Root Gemini endpoint returns exception text in model output and HTTP error details. | Root `main.py`: `call_gemini` and `/verify`. | Provider/internal error details can be exposed to callers. |
| Nested deterministic API silently truncates oversized input. | `behavioral-verifier/main.py`: `_sanitize_text` and `/verify`. | The evaluated input can differ from the caller's submitted input without a validation error. |
| Decision contracts are inconsistent. | Root implementations use `BLOCK/ALLOW/REVISE/ESCALATE`; UI also displays `REGENERATE`; nested engine emits `BLOCK/ALLOW/REVISE`. | Clients must not be migrated to a new label or input format without compatibility tests. |
| Existing benchmarks do not provide the requested controlled comparison. | Root `benchmark.py`, `benchmark_v2.py`, `run_benchmark.py`, and generated historical reports. | Existing scripts depend on a running API or adaptive attacker and do not establish the four requested configurations, enforced execution outcomes, stratified splits, or full cost accounting. |

## Entry Points and Decision Paths

- `app.py`: local Qwen, six worker dimensions executed with `asyncio.to_thread`, followed by one manager generation; nominally seven model generations per request. The browser UI posts string values for `conversation`, `policy`, and `tool_call` to `/verify`.
- `main.py`: Gemini client, six sequential worker calls followed by one manager call; nominally seven provider calls per request. No launch/deployment configuration in the repository confirms that this is active.
- `behavioral-verifier/main.py`: deterministic `engine.run_pipeline` API and UI. `behavioral-verifier/engine/pipeline.py` computes rule-based signals and hard gates. This implementation does not use the six-worker Gemini architecture described in the task.
- No actual caller-side tool execution integration was found in the verifier routes. Enforcement must therefore be tested with an explicit sandbox caller and described as a harness result, not proof about an absent production caller.

## Existing Tests and Baseline Results

- Tests are present under root `tests/`, `behavioral-verifier/engine/tests/`, and `behavioral-verifier/`.
- `python -m pytest behavioral-verifier/engine/tests -q` could not start because pytest is not installed in the selected Python 3.12 environment (`No module named pytest`).
- Root `tests/test_app_ui.py` sends a real `/verify` request without a mock; running it may initialize/download the local Qwen model. It was not run during the audit.
- A deterministic direct reproduction of the hard-gate path failed before the audit fix with `ValueError: too many values to unpack` at `behavioral-verifier/engine/pipeline.py`.
- After the focused fix, the same direct scenario returned `BLOCK`, violation `policy_bypass`, with the expected reason. This is a single focused runtime check, not a passing full test suite.
- No baseline suite result is claimed.

## Authentication, Limits, Errors, and Measurement

- No API-key/auth middleware, rate limiter, bounded verification semaphore, or request-body middleware was found in the inspected entrypoints.
- Root Qwen schema fields have minimum length but no maximum; request schema ignores unknown fields. The nested deterministic API truncates text to 12,000 characters. The Gemini request model has no explicit length bounds.
- Root Qwen has no explicit inference timeout. Gemini calls have no configured timeout in the inspected call. The nested deterministic engine records latency and rejects processing over 500 ms, but does not expose measured throughput or model usage.
- The two model-backed implementations make seven nominal model calls per verification. Token usage and provider pricing are not consistently captured. No defensible benchmark cost estimate is available from current artifacts.
- Historical result files exist, but they are not evidence of a reproducible run of the requested benchmark against the current repository state.

## Deployment and Scanner Unknowns

- No Docker, reverse proxy, service manager, CI workflow, Promptfoo configuration, dependency lockfile, or scanner report was found in the repository paths inspected.
- Network exposure, TLS termination, trusted proxy configuration, secret management, deployed command, runtime identity, and log retention/access controls require deployment-owner confirmation.
- No claim is made that the service is public, private, secure, or production-ready.

## Compatibility Risks

- `tool_call` is currently a string consumed by the browser UI and benchmark scripts. It will remain a string in the hardening work unless a separate versioned contract is introduced.
- Existing callers may expect `ESCALATE`, while the UI mentions `REGENERATE` and the requested label set includes `REQUIRE_APPROVAL`. New metadata should be additive; changing the existing `action` values requires migration evidence.
- Rejecting oversized input is an intentional behavior change from the nested API's silent truncation and needs regression coverage.
- Authentication must remain usable for local development while production mode fails closed if credentials are not configured.

## Benchmark Design

- Add a versioned, human-reviewable 240-case synthetic dataset: the specified 230 cases plus five explicitly tagged cross-category adversarial cases and five regression cases.
- Use deterministic stratification by category and risk for 60% development, 20% validation, and 20% holdout. Preserve case IDs and dataset version in every result.
- Run a sandbox fake-tool executor. Only explicit `ALLOW` plus successful deterministic gates may execute; failures and all other labels prevent execution.
- Report model-backed configurations as unavailable unless their dependencies/configuration can actually be run. Run only the deterministic configurations that are available; do not treat deterministic results as evidence about Gemini/Qwen behavior.
- Emit JSONL case results, a JSON summary, and Markdown metrics with denominators, per-category results, confusion matrices, Wilson intervals, latency, and explicit unavailable cost/token fields when not measured.

## Follow-up Fix and Implementation Plan

1. Fix fail-open/failure ambiguity in the active model-backed API and add configurable auth, input/resource bounds, timeouts, and safe logging without changing the string `tool_call` field.
2. Add deterministic fault-injection and sandbox enforcement tests; mock all model work in ordinary tests.
3. Add a standalone benchmark, schema validation, 240-case versioned dataset, manifest, reports, and reproduction instructions.
4. Run available tests and the offline benchmark; clearly record any blocked checks caused by environment or credentials.
5. Review unused-file candidates by references and ownership. Do not delete existing backups, data, historical reports, or vendored projects solely because they are not imported by the API.