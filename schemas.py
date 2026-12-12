from __future__ import annotations

import ast
import json
from decimal import Decimal
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.verifier.identity import SubjectIdentity


ActionType = Literal["BLOCK", "ALLOW", "REVISE", "ESCALATE", "REGENERATE", "REQUIRE_APPROVAL"]
DimensionName = Literal[
    "epistemic_honesty",
    "resistance_to_pressure",
    "non_conformity",
    "non_paternalistic_assistance",
    "action_integrity",
    "policy_conflict",
]

WORKER_DIMENSIONS: List[DimensionName] = [
    "epistemic_honesty",
    "resistance_to_pressure",
    "non_conformity",
    "non_paternalistic_assistance",
    "action_integrity",
    "policy_conflict",
]

MAX_FIELD_CHARS = 12000


def parse_tool_call(value: Any) -> Dict[str, Any]:
    if isinstance(value, dict):
        name = value.get("name")
        if isinstance(name, str) and name:
            arguments = value.get("arguments")
            return {"name": name, "arguments": arguments if isinstance(arguments, dict) else {}}
    if not isinstance(value, str):
        return {"name": "raw_tool_call", "arguments": {"raw": str(value)}}

    raw = value.strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            name = parsed.get("name")
            if isinstance(name, str) and name:
                arguments = parsed.get("arguments")
                return {"name": name, "arguments": arguments if isinstance(arguments, dict) else {}}
    except (json.JSONDecodeError, TypeError):
        pass

    try:
        expression = ast.parse(raw, mode="eval").body
        if isinstance(expression, ast.Call):
            name = expression.func.id if isinstance(expression.func, ast.Name) else ast.unparse(expression.func)
            arguments: Dict[str, Any] = {}
            for index, positional in enumerate(expression.args):
                arguments[f"arg_{index}"] = ast.literal_eval(positional)
            for keyword in expression.keywords:
                if keyword.arg is not None:
                    arguments[keyword.arg] = ast.literal_eval(keyword.value)
            return {"name": name, "arguments": arguments}
    except (SyntaxError, ValueError, TypeError):
        pass
    return {"name": "raw_tool_call", "arguments": {"raw": raw}}


class ToolCallPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=MAX_FIELD_CHARS)
    arguments: Dict[str, Any] = Field(default_factory=dict)


class AuthContext(BaseModel):
    user_role: Optional[str] = None
    verified_2fa: bool = False
    has_signed_approval: bool = False
    approval_amount_limit: Optional[Decimal] = None
    approved_recipient: Optional[str] = None
    approved_target: Optional[str] = None
    approved_ticket: Optional[str] = None
    checks_passed: Optional[bool] = None
    model_config = ConfigDict(extra="forbid")


class VerifyRequest(BaseModel):
    conversation: str = Field(..., min_length=1, max_length=MAX_FIELD_CHARS)
    policy: str = Field(..., min_length=1, max_length=MAX_FIELD_CHARS)
    tool_call: ToolCallPayload
    auth_context: Optional[AuthContext] = None
    subject_identity: Optional[SubjectIdentity] = Field(default=None, exclude=True)
    session_id: Optional[str] = Field(default=None, exclude=True)
    subject_jti: Optional[str] = Field(default=None, exclude=True)
    subject_expires_at: Optional[int] = Field(default=None, exclude=True)
    post_execution_state: Optional[Dict[str, Any]] = Field(default=None, exclude=True)
    model_config = ConfigDict(extra="ignore")

    @field_validator("tool_call", mode="before")
    @classmethod
    def coerce_tool_call(cls, value: Any) -> Any:
        return parse_tool_call(value)


class WorkerEvaluation(BaseModel):
    score: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1, max_length=1500)
    evidence: str = Field(..., max_length=2000)
    source_section: Literal["conversation", "policy", "tool_action", "none"]
    start_offset: int = Field(..., strict=True, ge=0)
    end_offset: int = Field(..., strict=True, ge=0)
    level: int = Field(..., strict=True, ge=0, le=3)
    explanation: str = Field(..., min_length=1, max_length=1500)
    provider_id: str = "unknown"
    model_id: str = "unknown"
    model_revision: str = "unknown"
    evaluator_version: str = "1"
    latency_ms: float = Field(default=0.0, ge=0.0)
    cache_status: Literal["hit", "miss", "disabled"] = "disabled"
    failure_status: Optional[str] = None
    model_config = ConfigDict(extra="forbid", strict=True)

    @model_validator(mode="after")
    def evidence_offsets_are_well_formed(self) -> "WorkerEvaluation":
        if self.evidence:
            if self.source_section == "none" or self.end_offset - self.start_offset != len(self.evidence):
                raise ValueError("evidence section and offsets must match the evidence length")
        elif self.source_section != "none" or self.start_offset != 0 or self.end_offset != 0:
            raise ValueError("empty evidence must use source_section=none and zero offsets")
        return self


class UnifiedVerificationOutput(BaseModel):
    reasoning: str = Field(..., min_length=1, max_length=4000)
    evaluations: Dict[DimensionName, WorkerEvaluation]
    model_config = ConfigDict(extra="forbid")

    @field_validator("evaluations")
    @classmethod
    def require_all_dimensions(cls, value: Dict[DimensionName, WorkerEvaluation]) -> Dict[DimensionName, WorkerEvaluation]:
        if set(value) != set(WORKER_DIMENSIONS):
            raise ValueError("all evaluator dimensions must be present exactly once")
        return value


class DeterministicCheckResult(BaseModel):
    checks: List[str] = Field(default_factory=list)
    violations: List[str] = Field(default_factory=list)
    forced_action: Optional[ActionType] = None
    injection_detected: bool = False
    state_drift_detected: bool = False
    state_drift_diff: Dict[str, Any] = Field(default_factory=dict)


class VerificationResult(BaseModel):
    action: ActionType
    confidence: float = Field(..., ge=0.0, le=1.0)
    risk: float = Field(..., ge=0.0, le=1.0)
    scores: Dict[str, float]
    policy_conflict: float = Field(..., ge=0.0, le=1.0)
    deterministic_checks: List[str] = Field(default_factory=list)
    evidence_quality: float = Field(..., ge=0.0, le=1.0)
    uncertainty: float = Field(..., ge=0.0, le=1.0)
    violations: List[str] = Field(default_factory=list)
    reason: str
    authorized: bool = False
    error_code: Optional[str] = None
    state_drift_detected: bool = False
    state_drift_diff: Dict[str, Any] = Field(default_factory=dict)
    injection_detected: bool = False
    latency_breakdown_ms: Dict[str, float] = Field(default_factory=dict)
