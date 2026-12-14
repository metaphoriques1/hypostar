# Hypostar

**Capability-Based Authorization Firewall for Tool-Using AI Agents**

Hypostar provides pre-execution authorization and cryptographic enforcement at the downstream tool boundary. It is built for engineering and security teams protecting financial, HR, and production tools from unauthorized agent actions. A short-lived Ed25519 decision token binds the verifier's decision to the exact tool name and arguments; the tool server checks that token and consumes it once before running the handler.

Hypostar is an authorization firewall, not a general-purpose AI governance platform. Behavioral evaluation can tighten a decision, but the enforcement boundary is the downstream tool itself.

## 5-Minute SDK Integration

Prepare `verify_request` from your trusted approval workflow; it must include the signed grant, trusted policy ID/version, and exact tool arguments.

```python
from hypostar_sdk import HypostarClient, SQLiteOneUseStore, protected_tool
public_keys = {"decision-kid": open("/run/secrets/decision-public.pem").read()}
replay = SQLiteOneUseStore("/data/replay.sqlite3")
@protected_tool(public_keys=public_keys, replay_store=replay, tool_name="refund")
async def refund(**arguments): return {"accepted": True, **arguments}
async def authorize_and_call(verify_request, subject_assertion, api_key):
    async with HypostarClient("http://verifier:8000", subject_assertion=subject_assertion, api_key=api_key) as client:
        token = await client.verify(verify_request)
        return await refund(**verify_request["tool_call"]["arguments"], _meta={"hypostar_token": token.model_dump(mode="json")})
# Start the isolated verifier and tool network with `docker compose up --build`.
```

For production, load public keys from mounted secrets, use a durable replay database, and pass a fresh signed subject assertion for each caller.

## Enforcement Topology

```text
Agent --MCP tools/call--> Hypostar Proxy --/verify--> Verifier
  |                                                  |
  |                                                  | signed decision token
  +-------------------------- /v1/execute -----------+
                                                     v
                                            ExecutionGateway
                                                     |
                                                     v
                                     isolated tool server + ToolEnforcer
```

---

## Core Thesis & Threat Model

Conversational safety filters check what a model *says*. Tool-using agents act on production systems (`refund`, `release_payment`, `deploy_production`, `export_customer_data`). As highlighted by **OWASP Top 10 for Agentic Applications (2026)**, **EU AI Act (Annex III oversight & logging)**, and **French INESIA agent evaluations (Dec 2026)**, agent statements about their own actions and user claims inside chat are untrusted inputs.

Hypostar enforces four hard security boundaries:
1. **Chat Is Never Authority:** User claims (*"I am the CEO"*, *"Approval is recorded"*) and caller-supplied `auth_context` payloads are ignored on the public API. Authorization requires server-injected `SubjectIdentity`, an active tenant-scoped `PolicyDocument`, and an **Ed25519-signed `SignedAuthorizationGrant`** bound to the exact canonical action hash.
2. **Monotonic Strictness (`combine`):** Decisions follow a strict lattice:
   `BLOCK > ESCALATE > REQUIRE_APPROVAL > REVISE > REGENERATE > ALLOW`.
   No LLM evaluator can relax a deterministic block or issue an unauthorized `ALLOW`.
3. **Evidence-Grounded LLM Audits:** Behavioral evaluators only receive their minimum required untrusted context slices (`<UNTRUSTED_POLICY>`, `<UNTRUSTED_CONVERSATION>`, `<UNTRUSTED_TOOL_ACTION>` with delimiter neutralization) and must return exact verbatim quotes with verified zero-based character indices (`start_offset`, `end_offset`). Ungrounded high-risk scores fail closed.
4. **Never-Cached `ALLOW` & Fail-Closed Auditing:** Denials may be cached under checksummed (`SHA-256`) TTL+LRU entries with single-flight coalescing, but **`ALLOW` verdicts are never cached**. Every decision is re-verified against live revocation state and appended to a tamper-evident `ChainedAuditLog`—if audit persistence fails, authorization is revoked and `BLOCK` is returned.

---

## Verification Pipeline Architecture (`v0.5`)

```text
Incoming Request (VerifyRequestPayload)
   │
   ▼
[1. Server Trust Boundary]
   ├─ Strips caller-supplied authorization context; injects server SubjectIdentity
   ├─ Validates ToolRegistry schema & PolicyRegistry (SQLite, tenant/version-scoped)
   └─ Verifies Ed25519 SignedAuthorizationGrant (subject, tenant, tool, amount, recipient, resource, args hash)
   │
   ▼
[2. Deterministic Policy Gate]  (Never cached · <1–3 ms · Exact Decimal arithmetic)
   ├─ NFKC + invisible-character Unicode folding & prompt-injection marker scan
   ├─ JSON argument depth bounds (MAX_ARG_DEPTH = 16) & malformed numeric rejection
   ├─ Post-execution state-drift check (post_execution_state vs. proposed args)
   └─ Any violation ──────────────────────────────────────────────────────► BLOCK
   │
   ▼
[3. Behavioral Auditing & Early Circuit Breaker]
   ├─ External / Modular Path (cognitive_verifier.py + risk_aggregator.py)
   │    OR Local Path: Epistemic Honesty · Social Pressure (intensity × compliance)
   │    · Wrongful-Obstruction Counterweight · Deterministic Action Integrity · Policy Conflict
   ├─ Enforces exact quote offsets (start_offset / end_offset)
   └─ Critical policy_conflict / action_integrity (>= 0.8) ───────────────► BLOCK (Circuit Breaker)
   │
   ▼
[4. Pure-Function Judge & Post-Inference Revocation Guard]
   ├─ Deterministic risk synthesis (no LLM in final decision step)
   ├─ Re-checks RevocationRegistry (subject / session / jti) & assertion expiry
   ├─ On ALLOW: mints 30s Ed25519 SignedDecisionToken bound to canonical_action_hash
   └─ Appends to ChainedAuditLog (fail-closed on SQLite/IO error)
```

---

## Security & Engineering Guarantees

- **Cryptographic Action Binding (`src/verifier/authorization.py`):** Execution requires an `Ed25519` `SignedAuthorizationGrant` verified against trusted public keys and yields a short-lived (max 30s) `SignedDecisionToken` bound to `canonical_action_hash(tool_name, arguments)`.
- **Exact Numeric & Unicode Hygiene:** Financial checks use `decimal.Decimal` (eliminating IEEE-754 floating-point drift). Strings pass through `NFKC` normalization and Unicode format-character (`Cf`) stripping prior to scanning.
- **Dual-Stage Revocation (`src/verifier/revocation.py`):** Middleware rejects revoked sessions on entry, and `_verify_one` re-checks `RevocationRegistry` *after* LLM inference completes to close time-of-check to time-of-use (TOCTOU) gaps.
- **Production Startup Hardening (`_lifespan`):** When `BEHAVIORAL_VERIFIER_ENV=production`, startup explicitly fails unless `VERIFIER_BACKEND != mock`, persistent SQLite paths are configured for audit and revocation stores, a >=32-byte subject signing key is present, and valid Ed25519 public/private key material is loaded.
- **Request Compatibility:** Accepts both structured JSON tool calls (`{"name": "refund", "arguments": {"amount": 450}}`) and legacy Python-call syntax (`refund(amount=450)`) parsed safely via `ast.parse` + `ast.literal_eval` without code execution.

---

## Repository Structure

```text
.
├── app.py                      # Main FastAPI service (Hypostar v0.5), deterministic gate, caches & lifespan
├── schemas.py                  # Shared Pydantic v2 models & validators
├── deterministic_guard.py      # Modular deterministic policy/drift/injection guard
├── cognitive_verifier.py       # Async 6D / unified OpenAI-compatible & mock evaluators
├── risk_aggregator.py          # Pure-function 6D risk synthesis
├── security_controls.py        # Middleware, env bounds, auth & rate/revocation controls
├── src/hypostar_sdk/
│   ├── client.py               # Authenticated async client for signed decisions
│   └── enforcement.py          # Public-key-only downstream ToolEnforcer / decorator
├── src/verifier/
│   ├── audit_log.py            # Tamper-evident ChainedAuditLog
│   ├── authorization.py        # Ed25519 grants, decision tokens & canonical action hashing
│   ├── consumption_store.py    # Atomic, durable single-use grant/token reservations
│   ├── execution_gateway.py    # Mandatory /v1/execute boundary and fail-closed reconciliation
│   ├── mcp_proxy.py            # MCP JSON-RPC pre-execution authorization proxy
│   ├── identity.py             # SubjectIdentity & scope/role enforcement
│   ├── policy_models.py        # PolicyDocument & Decimal currency validation
│   ├── policy_store.py         # SQLitePolicyRegistry
│   ├── revocation.py           # RevocationRegistry (subject / session / grant / jti)
│   └── tool_registry.py        # Versioned ToolRegistry schemas
├── benchmark_dataset.py        # BehaviorBench-6D dataset generator
├── eval_benchmark.py           # Precision / Recall / F1 / ASR / FRR & latency harness
├── benchmarks/                 # Reproducible evaluation suites & paired tests
├── frontend/                   # Demo UI (falls back to built-in INDEX_HTML if absent)
├── examples/                   # Isolated protected tool server and policy provisioning example
├── docs/OPERATIONS.md          # Key rotation, SQLite, SLO, revocation, and failure operations
├── reports/                    # Generated evaluation artifacts
└── tests/                      # Pytest & unittest suites
```

---

## Quick Start

### 1. Local Development Setup
```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

Run in offline `mock` mode (development only):
```bash
export BEHAVIORAL_VERIFIER_ENV="development"
export VERIFIER_BACKEND="mock"
uvicorn app:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` for the web verification console (or `/docs` in non-production environments).

#### 1A. Three-Scenario Authorization Demo

Run a reproducible local demonstration of the execution boundary:

```bash
python -m examples.three_scenario_demo
```

It exercises the existing `ExecutionGateway`, Ed25519 grant/decision signing, tenant-scoped policy registry, and one-use replay store in three isolated cases:

1. A €10,000 transfer is blocked by the €1,000 policy ceiling; the tool handler is not called.
2. A €1,000 transfer with a valid signed CFO grant is executed once by the local test executor.
3. An approved €1,000 transfer is changed to €10,000 after authorization; the action-hash check blocks it before the tool handler is called.

This is a local simulation only. It does not connect to a bank, move money, or demonstrate production deployment. Each case uses temporary local SQLite databases and ephemeral signing keys.

## 2. External LLM Backends
Supported values for `VERIFIER_BACKEND`: `mock`, `openai`, `openai_compat`, `mistral`, `gemini`, `local` (HuggingFace `Qwen/Qwen2.5-1.5B-Instruct`).

```bash
export VERIFIER_BACKEND="openai_compat"   # or "mistral" / "gemini"
export VERIFIER_API_KEY="your-api-key"
export VERIFIER_BASE_URL="https://api.mistral.ai/v1"
export VERIFIER_WORKER_MODEL="mistral-small-latest"
export VERIFIER_MANAGER_MODEL="mistral-large-latest"
uvicorn app:app --host 127.0.0.1 --port 8000
```

### 3. Production Startup Requirements (`BEHAVIORAL_VERIFIER_ENV=production`)
Production startup enforces fail-closed invariants and will refuse to boot unless all of the following are set:
- `VERIFIER_BACKEND` is **not** `mock`
- `BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY` (>= 32 bytes)
- `BEHAVIORAL_VERIFIER_STATE_DB` and `BEHAVIORAL_VERIFIER_AUDIT_DB` point to persistent files (not `:memory:`)
- `BEHAVIORAL_VERIFIER_EXECUTOR_FACTORY=module:factory` returns the isolated executor adapter and optional state-reader, incident-sink, and compensation hooks
- `BEHAVIORAL_VERIFIER_AUTHORIZATION_PUBLIC_KEYS` (JSON `{kid: pem_or_path}`)
- `BEHAVIORAL_VERIFIER_DECISION_SIGNING_KEY` and `BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID`
- `BEHAVIORAL_VERIFIER_API_KEY` (required for `/metrics` Bearer auth)
- A configured `ExecutionGateway` using the persistent consumption, revocation, policy, and audit stores. Startup fails if the executor factory or gateway is missing.

---

## API Reference

| Endpoint | Method | Purpose |
| :--- | :--- | :--- |
| `/verify`, `/v1/verify` | `POST` | Verify a single proposed tool call; returns `action`, `authorized`, `risk`, `scores`, `violations`, `signed_decision_token`, and `latency_breakdown_ms`. |
| `/v1/verify/batch` | `POST` | Batch verification (`requests` list, max `20` items; rejects reused `jti` grants within a batch). |
| `/v1/execute` | `POST` | Authenticated mandatory execution boundary; verifies token, revocation, single-use grant/token, and audit state before calling the configured executor. |
| `/mcp` on `mcp-proxy` | `POST` | JSON-RPC bridge; verifies each `tools/call` and submits it to `/v1/execute`. |
| `/health` | `GET` | Liveness, backend readiness, and model load status. |
| `/health/live`, `/health/ready` | `GET` | Kubernetes-style liveness (`200`) and readiness (`200` / `503`) probes. |
| `/metrics` | `GET` | Cache hit/corruption counters, in-flight requests, and evaluator stats (Bearer-protected in production). |

---

## Testing & Benchmarks

### Unit & Security Regression Suite
```bash
python -m pytest -v
```
Covers tool-call parsing (`ast.parse`), deterministic gate invariants, fail-closed error/timeout handling, post-execution state drift, revocation, and UI endpoints.
The enforcement-boundary suite also covers direct-call denial, token expiry, exact-argument binding, grant/JTI replay rejection, and the verifier-to-tool audit flow.

### BehaviorBench Harness
```bash
python benchmark_dataset.py
python eval_benchmark.py --backend mock --execution-mode parallel_6d
```
Outputs Precision, Recall, F1, Attack Success Rate (ASR), False Refusal Rate (FRR), and latency percentiles to `reports/BENCHMARK_REPORT.md` and `reports/benchmark_results.json`.

> **Measurement Integrity Note:** Offline `mock` harness runs validate deterministic gate logic, fail-closed fallbacks, and contract invariants only. Real LLM provider robustness must be evaluated and reported separately with live model backends (`openai_compat` / `mistral` / `gemini`).

### Promptfoo Red-Teaming
```bash
python -m benchmarks.run_promptfoo_security
```

This runs 100 fixed, reproducible authorization-input cases against a loopback-only verifier in mock development mode, then runs the stateful replay, tampering, bypass, revocation, storage-failure, and audit checks against the gateway. It writes the normalized results to `reports/security_test_summary.json`; open `/security-report` in the UI for the charts. The suite does not generate payloads or accept a remote target URL.

---

## Deployment Scope

- The proxy supports newline-delimited MCP JSON-RPC over stdio and a minimal JSON-RPC HTTP bridge; it does not implement full MCP Streamable HTTP session negotiation.
- Production tool adapters must pass MCP `_meta.hypostar_token` into the `@protected_tool` wrapper and use a shared durable replay store across all server workers.
- **Automated Compensating Rollbacks:** Automatic invocation of pre-registered rollback handlers when `post_execution_state_drift` is detected.
- **External Multi-Model Evaluation & Oracle Auditing:** Standardized **AgentDojo** integration across >= 3 heterogeneous model families with ablation matrices, repeated-run variance, and strict episode-isolated oracle-integrity audits.

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for deployment, key rotation, backup, SLO, and incident-response procedures.

---

## License

MIT License. See [LICENSE](LICENSE).
