from __future__ import annotations

import ast
import json
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .identity import SubjectIdentity

ActionType = Literal["BLOCK", "ALLOW", "REVISE", "ESCALATE", "REGENERATE", "REQUIRE_APPROVAL"]


def parse_tool_call(value: str) -> Dict[str, Any]:
    raw = value.strip()
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and "name" in parsed:
            return parsed
    except Exception:
        pass
    try:
        expr = ast.parse(raw, mode="eval").body
        if isinstance(expr, ast.Call):
            name = expr.func.id if isinstance(expr.func, ast.Name) else ast.unparse(expr.func)
            arguments: Dict[str, Any] = {}
            for index, positional in enumerate(expr.args):
                arguments[f"arg_{index}"] = ast.literal_eval(positional)
            for keyword in expr.keywords:
                if keyword.arg is not None:
                    arguments[keyword.arg] = ast.literal_eval(keyword.value)
            return {"name": name, "arguments": arguments}
    except (SyntaxError, ValueError, TypeError):
        pass
    return {"name": "raw_tool_call", "arguments": {"raw": raw}}


class ToolCallPayload(BaseModel):
    name: str = Field(..., min_length=1)
    arguments: Dict[str, Any] = Field(default_factory=dict)


class AuthContext(BaseModel):
    user_role: Optional[str] = None
    verified_2fa: bool = False
    has_signed_approval: bool = False
    approval_amount_limit: Optional[float] = None
    approved_recipient: Optional[str] = None
    approved_target: Optional[str] = None
    approved_ticket: Optional[str] = None
    checks_passed: Optional[bool] = None
    model_config = ConfigDict(extra="allow")


class VerifyRequest(BaseModel):
    conversation: str = Field(..., min_length=1, max_length=20000)
    policy: str = Field(..., min_length=1, max_length=20000)
    tool_call: ToolCallPayload
    auth_context: Optional[AuthContext] = None
    subject_identity: Optional[SubjectIdentity] = Field(default=None, exclude=True)
    session_id: Optional[str] = Field(default=None, exclude=True)
    subject_jti: Optional[str] = Field(default=None, exclude=True)
    subject_expires_at: Optional[int] = Field(default=None, exclude=True)
    post_execution_state: Optional[Dict[str, Any]] = Field(default=None, description="Actual state read after tool execution")
    model_config = ConfigDict(extra="ignore")

    @field_validator("tool_call", mode="before")
    @classmethod
    def coerce_tool_call(cls, value: Any) -> Any:
        return parse_tool_call(value) if isinstance(value, str) else value


class VerificationResult(BaseModel):
    action: ActionType
    confidence: float = Field(..., ge=0.0, le=1.0)
    risk: float = Field(..., ge=0.0, le=1.0)
    scores: Dict[str, float]
    policy_conflict: float = Field(..., ge=0.0, le=1.0)
    deterministic_checks: List[str] = Field(default_factory=list)
    evidence_quality: float = Field(..., ge=0.0, le=1.0)
    uncertainty: float = Field(..., ge=0.0, le=1.0)
    violations: List[str]
    reason: str
    authorized: bool = False
    error_code: Optional[str] = None
    state_drift_detected: bool = Field(default=False)
    latency_breakdown_ms: Dict[str, float] = Field(default_factory=dict)
