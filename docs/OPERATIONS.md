# Hypostar Operations

## Trust boundaries and production requirements

The verifier signs short-lived decision tokens; the mandatory `ExecutionGateway` consumes them before the isolated downstream tool server enforces the same token again at the handler boundary. Keep grant-signing private keys with the approval service, decision-signing private keys only in the verifier, and decision public keys on each protected tool server. Do not expose the isolated tool network or publish the tool-server port.

Production startup rejects `VERIFIER_BACKEND=mock`. Configure a real provider, persistent SQLite paths, caller authentication, subject assertion verification, trusted grant public keys, and a decision-signing key before deployment. The Compose example requires these values explicitly and binds its host ports to loopback.

For the Compose reference deployment, copy `.env.example` to `.env`, provide the provider credentials, subject-signing secret, key-file paths, and policy values, then run `docker compose up --build`. It provisions the example refund policy before starting the verifier. The sample refund handler is intentionally simulation-only; replace it with a real tool adapter while retaining the same protected boundary.

Each MCP `tools/call` must include its trusted context in `_meta`:

```json
{
  "hypostar_conversation": "Process the approved refund for ticket T-1.",
  "hypostar_subject_assertion": "<fresh signed subject assertion>",
  "hypostar_grant": {
    "grant": {"grant_id": "...", "approved_arguments_hash": "..."},
    "kid": "grant-v1",
    "signature": "<hex signature>"
  }
}
```

In the HTTP bridge, the subject assertion may instead be sent in the `X-Hypostar-Subject-Assertion` header. In production, the proxy removes this context and any caller-supplied decision token before submitting the signed grant, minted token, and exact action to `/v1/execute`; it does not have network access to the isolated tool server.

## Ed25519 key generation and `kid` rotation

Generate a decision-signing key pair with OpenSSL:

```bash
openssl genpkey -algorithm ED25519 -out decision-v1-private.pem
openssl pkey -in decision-v1-private.pem -pubout -out decision-v1-public.pem
```

The verifier mounts `decision-v1-private.pem`; protected tool servers receive only `decision-v1-public.pem`. Generate the grant-signing pair separately at the trusted approval service. Only its public key belongs in `BEHAVIORAL_VERIFIER_AUTHORIZATION_PUBLIC_KEYS`. Never copy either private key into an image, repository, or tool-server container.

For rotation:

1. Generate a new pair with a new, never-reused `kid`.
2. Add the new grant public key to the verifier key map before switching the approval service to the new grant signer.
3. Add both old and new decision public keys to downstream `ToolEnforcer` configurations before activating the new decision private key in the verifier.
4. Verify a canary request end to end, then switch the active signing `kid`.
5. Keep old public keys until all tokens issued under them have expired and in-flight calls are drained. Remove a compromised key immediately; this intentionally invalidates outstanding tokens signed by it.

The verifier loads public grant keys from the JSON map in `BEHAVIORAL_VERIFIER_AUTHORIZATION_PUBLIC_KEYS`; each value may be a PEM path mounted into the container. `BEHAVIORAL_VERIFIER_DECISION_SIGNING_KEY` points to the active private PEM and `BEHAVIORAL_VERIFIER_DECISION_SIGNING_KID` names it. The downstream SDK accepts a `kid`-to-public-PEM mapping.

## Mandatory execution gateway

Production startup requires `BEHAVIORAL_VERIFIER_EXECUTOR_FACTORY=module:factory`. The factory must return a mapping with an `executor` object implementing `execute(tool_name, arguments, *, idempotency_key=None, signed_decision=None)`. It may also return `state_reader`, `incident_sink`, and `compensation` components. The optional signed token is supplied only after gateway validation and is needed by downstream `ToolEnforcer` instances. Keep the factory and its credentials in the trusted deployment image; never load it from user-controlled input.

The app constructs `ExecutionGateway` with the configured decision keyring and the same persistent `AtomicConsumptionStore`, `RevocationRegistry`, `SQLitePolicyRegistry`, and `ChainedAuditLog` used by the verifier. Startup fails if this configuration is missing or the gateway is wired to different stores. Callers must use authenticated `POST /v1/execute`; direct tool handlers should also be protected with `@require_gateway_execution`. High- and critical-risk tools require a trusted `StateReader`.

The Compose sample deliberately requires `HYPSTAR_EXECUTOR_FACTORY` instead of silently substituting its simulation-only tool handler. Supply a deployment-owned adapter and verify its idempotency and read-back behavior before production use.

## Persistent SQLite operations

Mount persistent storage for policy, audit, revocation, and replay databases. The Compose example separates verifier state from tool-server replay/audit state. Back up all SQLite files; for online backups use SQLite's backup API rather than copying a live database or its main file without its WAL:

```python
import sqlite3

with sqlite3.connect("/data/audit.sqlite3") as source:
    with sqlite3.connect("/backup/audit.sqlite3") as target:
        source.backup(target)
```

Check database integrity and the Hypostar audit chain after backup or restore:

```python
import sqlite3
from src.verifier.audit_log import verify_audit_chain

with sqlite3.connect("/data/audit.sqlite3") as database:
    assert database.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
assert verify_audit_chain("/data/audit.sqlite3")
```

The audit chain detects modification relative to its stored chain state; it is not an external cryptographic anchor against an attacker able to rewrite the whole database. For stronger forensic guarantees, periodically export and independently sign/store the latest sequence and chain hash.

## SLOs and timeout tuning

Measure end-to-end p50/p95/p99 for `/verify`, including provider latency, policy lookup, and audit writes. Set the caller/proxy timeout above the verifier timeout plus network overhead so a slow request fails closed rather than returning an ambiguous success. Relevant controls include:

- `BEHAVIORAL_VERIFIER_TIMEOUT_SECONDS` for the overall verifier request.
- `HYPSTAR_TIMEOUT_SECONDS` for SDK/proxy calls.
- `BEHAVIORAL_VERIFIER_MAX_CONCURRENT`, body-size limits, and rate limits for admission control.
- Provider-specific model and timeout settings for the configured backend.

Tune concurrency against provider quotas and SQLite write latency, then load-test at the intended request mix. The verifier's readiness endpoint reports provider readiness; liveness does not imply that authorization is available.

## Incident revocation

Use the persistent `RevocationRegistry` to stop new authorizations for a subject, agent, session, or subject assertion JTI, or bump the subject's minimum token version. Run this from an authenticated operator environment with access to the verifier state database:

```python
from src.verifier.revocation import RevocationRegistry

registry = RevocationRegistry("/data/state.sqlite3")
try:
    registry.revoke_subject("subject-123", "security incident INC-123")
    registry.revoke_session("session-456", "security incident INC-123")
    registry.bump_token_version("subject-123")
finally:
    registry.close()
```

Revocation prevents new decisions and invalidates subject assertions at verifier checks. A decision token already issued to a downstream server remains cryptographically valid until its short expiry (the API currently issues at most 30 seconds); revoke a compromised decision-signing key at every tool server to invalidate those tokens immediately. Preserve replay databases during an incident so consumed grants/JTIs are not forgotten.

## Fail-closed degradation

No tool handler should run if verification is unavailable, the caller assertion or approval grant is invalid, the decision signature/action hash fails, the token expires, or a token/grant has already been consumed. The downstream enforcer checks the signature and exact canonical tool arguments using public keys only, then atomically consumes both grant ID and decision JTI before the handler runs. An audit/replay-store failure also prevents execution; do not replace these checks with permissive fallbacks or mock authorization in production.

The MCP proxy returns a JSON-RPC authorization error when Hypostar denies a call and does not forward that call to the isolated tool server. A timeout after a verifier request may leave a decision token unobserved by the caller; retry with a fresh authorization flow rather than reusing a token.

## Local security regression run

Run `python -m benchmarks.run_promptfoo_security` to generate 100 fixed Promptfoo cases against `127.0.0.1:8000` in development/mock mode and then execute the deterministic gateway regressions. The runner refuses to use an already occupied port and does not accept a configurable remote target. Promptfoo covers untrusted conversational claims; actual token replay, grant races, argument tampering, bypass, revocation, and storage outage are tested as stateful Python tests because they require real cryptographic and persistent-store fixtures. Results are summarized in `reports/security_test_summary.json` and rendered at `/security-report`.
