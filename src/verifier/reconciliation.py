from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Mapping, Protocol


class ReconciliationStatus(StrEnum):
    MATCH = "MATCH"
    DRIFT = "DRIFT"
    UNKNOWN = "UNKNOWN"
    REQUIRES_INVESTIGATION = "REQUIRES_INVESTIGATION"


@dataclass(frozen=True)
class ReconciliationResult:
    status: ReconciliationStatus
    incident_id: str | None = None
    differences: Mapping[str, tuple[Any, Any]] = field(default_factory=dict)
    reason: str = ""


@dataclass(frozen=True)
class StateRead:
    values: Mapping[str, Any]
    source: str
    observed_at: str


class StateReader(Protocol):
    def read_state(self, *, tenant_id: str, resource_id: str | None) -> StateRead | None: ...


class IncidentSink(Protocol):
    def record_incident(self, result: ReconciliationResult, *, action_hash: str, tenant_id: str) -> None: ...


def reconcile_state(
    *,
    expected: Mapping[str, Any],
    actual: StateRead | None,
    action_hash: str,
    tenant_id: str,
    incidents: IncidentSink | None = None,
) -> ReconciliationResult:
    if actual is None:
        return ReconciliationResult(
            ReconciliationStatus.UNKNOWN,
            reason="Trusted post-execution state is unavailable.",
        )
    differences = {
        key: (value, actual.values.get(key))
        for key, value in expected.items()
        if key not in actual.values or actual.values[key] != value
    }
    if not differences:
        return ReconciliationResult(ReconciliationStatus.MATCH, reason=f"State matched from {actual.source}.")
    result = ReconciliationResult(
        ReconciliationStatus.REQUIRES_INVESTIGATION,
        incident_id=uuid.uuid4().hex,
        differences=differences,
        reason="Post-execution state differs from the authorized action.",
    )
    if incidents is not None:
        incidents.record_incident(result, action_hash=action_hash, tenant_id=tenant_id)
    return result
