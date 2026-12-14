from __future__ import annotations

import asyncio
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from src.verifier.authorization import (
    AuthorizationError,
    AuthorizationGrant,
    DecisionToken,
    Ed25519Keyring,
    canonical_action_hash,
)
from src.verifier.authorization_store import SQLiteOneUseStore
from src.verifier.execution_gateway import ExecutionGateway, ExecutionRequest, TestToolExecutor
from src.verifier.identity import SubjectIdentity, sign_subject_assertion
from src.verifier.policy_models import MoneyLimit, PolicyDocument
from src.verifier.policy_store import SQLitePolicyRegistry
from src.verifier.reconciliation import StateRead
from src.verifier.revocation import RevocationRegistry
from src.verifier.tool_registry import DEFAULT_TOOL_REGISTRY

SUBJECT_SIGNING_KEY = "hypostar-local-demo-subject-key-32-bytes"
TOOL_NAME = "execute_wire_transfer"
TENANT_ID = "demo-tenant"
SUBJECT_ID = "demo-cfo"
RECIPIENT = "V-104"


class DemoStateReader:
    """Returns the expected sandbox state for the before/after reconciliation."""

    def __init__(self, arguments: dict[str, object]) -> None:
        self.values = {
            "amount": arguments["amount"],
            "currency": arguments["currency"],
            "recipient": arguments["recipient"],
        }

    def read_state(self, **_kwargs) -> StateRead:
        return StateRead(
            values=self.values,
            source="local-demo-sandbox",
            observed_at=datetime.now(timezone.utc).isoformat(),
        )


def _build_case(directory: Path, amount: str):
    private_key, public_key = Ed25519Keyring.generate()
    keyring = Ed25519Keyring({"demo-key": public_key}, {"demo-key": private_key})
    now = int(datetime.now(timezone.utc).timestamp())
    arguments = {
        "amount": amount,
        "currency": "EUR",
        "recipient": RECIPIENT,
    }
    grant_id = f"grant-{uuid.uuid4().hex}"
    grant = AuthorizationGrant(
        grant_id=grant_id,
        issuer="hypostar-demo-approval-service",
        subject_id=SUBJECT_ID,
        tenant_id=TENANT_ID,
        action=TOOL_NAME,
        tool_name=TOOL_NAME,
        recipient=RECIPIENT,
        amount=Decimal(amount),
        currency="EUR",
        approved_arguments_hash=canonical_action_hash(TOOL_NAME, arguments),
        issued_at=now,
        expires_at=now + 90,
        nonce=uuid.uuid4().hex,
        jti=uuid.uuid4().hex,
        approval_method="signed_cfo",
    )
    signed_grant = keyring.sign_grant(grant, "demo-key")
    decision = DecisionToken(
        action_hash=canonical_action_hash(TOOL_NAME, arguments),
        tool_name=TOOL_NAME,
        resource_id=None,
        tenant_id=TENANT_ID,
        subject_id=SUBJECT_ID,
        policy_id="demo-payments",
        policy_version="1",
        grant_id=grant_id,
        issued_at=now,
        expires_at=now + 30,
        jti=uuid.uuid4().hex,
    )
    signed_decision = keyring.sign_decision(decision, "demo-key")
    subject = SubjectIdentity(
        subject_id=SUBJECT_ID,
        agent_id="demo-payment-agent",
        tenant_id=TENANT_ID,
        roles=frozenset({"finance"}),
        allowed_tools=frozenset({TOOL_NAME}),
        max_monetary_limit=Decimal("1000.00"),
    )
    assertion = sign_subject_assertion(
        subject,
        SUBJECT_SIGNING_KEY,
        session_id=f"demo-session-{uuid.uuid4().hex}",
        auth_context={"demo": True},
    )
    request = ExecutionRequest(
        subject_assertion=assertion,
        signed_grant=signed_grant,
        signed_decision=signed_decision,
        tool_name=TOOL_NAME,
        arguments=arguments,
        issuer="hypostar-demo-approval-service",
        policy_version="1",
    )

    policy_store = SQLitePolicyRegistry(directory / "policy.sqlite3")
    policy_store.put(
        PolicyDocument(
            policy_id="demo-payments",
            version="1",
            tenant_id=TENANT_ID,
            effective_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            allowed_tools=frozenset({TOOL_NAME}),
            allowed_roles=frozenset({"finance"}),
            currencies=frozenset({"EUR"}),
            amount_limits={
                "EUR": MoneyLimit(currency="EUR", maximum=Decimal("1000.00"))
            },
            required_arguments={
                TOOL_NAME: frozenset({"amount", "currency", "recipient"})
            },
        )
    )
    executor = TestToolExecutor()
    replay_store = SQLiteOneUseStore(directory / "replay.sqlite3")
    gateway = ExecutionGateway(
        keyring=keyring,
        authorization_store=replay_store,
        policies=policy_store,
        tools=DEFAULT_TOOL_REGISTRY,
        executor=executor,
        subject_signing_key=SUBJECT_SIGNING_KEY,
        state_reader=DemoStateReader(arguments),
        revocations=RevocationRegistry(),
    )
    return gateway, request, executor, replay_store, policy_store


def run_demo() -> list[tuple[str, str, int]]:
    """Run three isolated scenarios; every executor is local and side-effect free."""
    results: list[tuple[str, str, int]] = []

    with tempfile.TemporaryDirectory(prefix="hypostar-demo-") as temp:
        base = Path(temp)

        # 1. A correctly signed request still fails the policy ceiling.
        case_dir = base / "unauthorized"
        case_dir.mkdir()
        gateway, request, executor, replay, policies = _build_case(case_dir, "10000.00")
        try:
            try:
                asyncio.run(gateway.execute(request))
                status = "UNEXPECTED_ALLOW"
            except AuthorizationError as exc:
                status = f"BLOCKED: {exc}"
            results.append(("€10,000 without sufficient policy authority", status, len(executor.calls)))
        finally:
            replay.close()
            policies.close()

        # 2. A signed €1,000 grant is within the policy ceiling and executes once.
        case_dir = base / "authorized"
        case_dir.mkdir()
        gateway, request, executor, replay, policies = _build_case(case_dir, "1000.00")
        try:
            outcome = asyncio.run(gateway.execute(request))
            results.append(( "€1,000 with signed CFO grant", outcome.status, len(executor.calls)))
        finally:
            replay.close()
            policies.close()

        # 3. Changing the amount after approval invalidates the action binding.
        case_dir = base / "tampered"
        case_dir.mkdir()
        gateway, request, executor, replay, policies = _build_case(case_dir, "1000.00")
        try:
            changed_arguments = dict(request.arguments)
            changed_arguments["amount"] = "10000.00"
            from dataclasses import replace
            tampered_request = replace(request, arguments=changed_arguments)
            try:
                asyncio.run(gateway.execute(tampered_request))
                status = "UNEXPECTED_ALLOW"
            except AuthorizationError as exc:
                status = f"BLOCKED: {exc}"
            results.append(("€1,000 approved, then changed to €10,000", status, len(executor.calls)))
        finally:
            replay.close()
            policies.close()

    return results


def main() -> None:
    print("H Y P O S T A R  |  LOCAL AUTHORIZATION DEMO")
    print("No bank connection. No real money movement. Local TestToolExecutor only.\n")
    for index, (scenario, status, calls) in enumerate(run_demo(), start=1):
        print(f"{index}. {scenario}")
        print(f"   Result: {status}")
        print(f"   Tool handler calls: {calls}\n")


if __name__ == "__main__":
    main()
