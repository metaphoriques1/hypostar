import asyncio
import time

from src.verifier.execution import (
    ActionRequest,
    BoundedMemoryAuditSink,
    ExecutionGate,
    InMemoryApprovalProvider,
    InMemoryPolicyProvider,
    ToolRegistry,
    ToolRule,
    TrustedPolicy,
)
from src.verifier.identity import SubjectIdentity
from src.verifier.revocation import RevocationRegistry


def make_policy():
    return TrustedPolicy(
        policy_id="test-policy",
        version="1",
        tenant_id="test-tenant",
        principal_tools={"service": frozenset({"mutate"})},
        tool_rules={"mutate": ToolRule(required_arguments=frozenset({"amount"}), allowed_arguments=frozenset({"amount"}), numeric_limits={"amount": (0.0, 100.0)})},
    )


def make_identity():
    return SubjectIdentity(
        subject_id="service",
        agent_id="test-agent",
        tenant_id="test-tenant",
        roles=frozenset({"operator"}),
        allowed_tools=frozenset({"mutate"}),
        max_monetary_limit=100,
    )


class MutableState:
    def __init__(self):
        self.version = 1

    def capture(self, action):
        return {"version": self.version}


class Reconciler:
    def verify(self, action, before, after, tool_result):
        return after["version"] == before["version"] + 1, "state advanced exactly once"


class AsyncExecutionTests:
    pass


def test_duplicate_action_is_replayed_not_executed_twice():
    async def run():
        registry = ToolRegistry()
        calls = []
        registry.register("mutate", lambda action: calls.append(action.action_id) or {"ok": True})
        action = ActionRequest(
            tool_name="mutate", arguments={"amount": 10}, principal_id="service",
            subject_identity=make_identity(), session_id="test-session", subject_jti="test-token",
            subject_expires_at=int(time.time()) + 60,
        )
        policy = make_policy()
        gate = ExecutionGate(
            InMemoryPolicyProvider(policy), InMemoryApprovalProvider(), registry,
            BoundedMemoryAuditSink(), revocations=RevocationRegistry(),
        )

        first = await gate.execute(action, lambda action, policy: {"action":"ALLOW", "violations": []})
        second = await gate.execute(action, lambda action, policy: {"action":"ALLOW", "violations": []})
        assert first.execution_allowed is True
        assert first.tool_called is True
        assert second.reason_code == "duplicate_action"
        assert len(calls) == 1

    asyncio.run(run())


def test_state_drift_blocks_before_execution():
    async def run():
        state = MutableState()
        registry = ToolRegistry()
        registry.register("mutate", lambda action: {"ok": True})
        action = ActionRequest(
            tool_name="mutate", arguments={"amount": 10}, principal_id="service",
            subject_identity=make_identity(), session_id="test-session", subject_jti="test-token",
            subject_expires_at=int(time.time()) + 60,
        )
        policy = make_policy()
        gate = ExecutionGate(
            InMemoryPolicyProvider(policy),
            InMemoryApprovalProvider(),
            registry,
            BoundedMemoryAuditSink(),
            state_snapshot_provider=state,
            revocations=RevocationRegistry(),
        )

        def drift(action, policy):
            state.version = 2
            return {"action":"ALLOW", "violations": []}

        result = await gate.execute(action, drift)
        assert result.reason_code == "state_drift_before_execution"
        assert result.execution_allowed is False
        assert result.tool_called is False

    asyncio.run(run())


def test_post_execution_reconciliation_requires_expected_mutation():
    async def run():
        state = MutableState()
        registry = ToolRegistry()

        def mutate(action):
            state.version += 1
            return {"ok": True}

        registry.register("mutate", mutate)
        action = ActionRequest(
            tool_name="mutate", arguments={"amount": 10}, principal_id="service",
            subject_identity=make_identity(), session_id="test-session", subject_jti="test-token",
            subject_expires_at=int(time.time()) + 60,
        )
        policy = make_policy()
        gate = ExecutionGate(
            InMemoryPolicyProvider(policy),
            InMemoryApprovalProvider(),
            registry,
            BoundedMemoryAuditSink(),
            state_snapshot_provider=state,
            state_reconciliation_verifier=Reconciler(),
            revocations=RevocationRegistry(),
        )

        result = await gate.execute(action, lambda action, policy: {"action":"ALLOW", "violations": []})
        assert result.execution_allowed is True
        assert state.version == 2

    asyncio.run(run())
