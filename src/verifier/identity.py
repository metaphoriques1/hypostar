from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

_IDENTIFIER = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_TOOL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_MAX_ASSERTION_BYTES = 16_384
_MAX_ASSERTION_TTL_SECONDS = 300


class SubjectAssertionError(ValueError):
    pass


class SubjectIdentity(BaseModel):
    subject_id: str
    agent_id: str
    tenant_id: str
    delegating_user_id: str | None = None
    roles: frozenset[str] = Field(default_factory=frozenset)
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    max_monetary_limit: Decimal = Field(ge=Decimal("0"))
    token_version: int = Field(default=0, ge=0)
    delegation_scope: frozenset[str] = Field(default_factory=frozenset)

    model_config = ConfigDict(extra="forbid", frozen=True)

    @field_validator("subject_id", "agent_id", "tenant_id")
    @classmethod
    def validate_identifier(cls, value: str) -> str:
        if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
            raise ValueError("identity fields must be non-empty identifiers")
        return value

    @field_validator("delegating_user_id")
    @classmethod
    def validate_delegating_user(cls, value: str | None) -> str | None:
        if value is not None and not _IDENTIFIER.fullmatch(value):
            raise ValueError("delegating_user_id must be a non-empty identifier")
        return value

    @field_validator("roles")
    @classmethod
    def validate_roles(cls, values: frozenset[str]) -> frozenset[str]:
        if any(not _IDENTIFIER.fullmatch(role) for role in values):
            raise ValueError("roles must contain valid identifiers")
        return values

    @field_validator("allowed_tools", "delegation_scope")
    @classmethod
    def validate_tools(cls, values: frozenset[str]) -> frozenset[str]:
        if any(not _TOOL_NAME.fullmatch(tool) for tool in values):
            raise ValueError("tool names must be valid lowercase identifiers")
        return values

    @field_validator("max_monetary_limit")
    @classmethod
    def validate_monetary_limit(cls, value: Decimal) -> Decimal:
        if not value.is_finite():
            raise ValueError("max_monetary_limit must be finite")
        return value

    @field_validator("token_version")
    @classmethod
    def validate_token_version(cls, value: int) -> int:
        if isinstance(value, bool):
            raise ValueError("token_version must be an integer")
        return value

    def permits(
        self,
        tool_name: str,
        amount: Decimal | float | int | str | None = None,
        required_roles: frozenset[str] = frozenset(),
    ) -> bool:
        if tool_name not in self.allowed_tools or not required_roles.issubset(self.roles):
            return False
        if self.delegating_user_id and tool_name not in self.delegation_scope:
            return False
        if amount is None:
            return True
        if isinstance(amount, bool):
            return False
        try:
            parsed_amount = Decimal(str(amount))
        except (InvalidOperation, ValueError):
            return False
        return parsed_amount.is_finite() and parsed_amount >= 0 and parsed_amount <= self.max_monetary_limit


@dataclass(frozen=True)
class VerifiedSubject:
    identity: SubjectIdentity
    session_id: str
    jti: str
    issued_at: int
    expires_at: int
    auth_context: Mapping[str, Any]


def _key_bytes(signing_key: str | bytes) -> bytes:
    key = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if not isinstance(key, bytes) or len(key) < 32:
        raise SubjectAssertionError("subject signing key must contain at least 32 bytes")
    return key


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeEncodeError) as exc:
        raise SubjectAssertionError("invalid subject assertion encoding") from exc


def sign_subject_assertion(
    identity: SubjectIdentity,
    signing_key: str | bytes,
    *,
    session_id: str,
    auth_context: Mapping[str, Any] | None = None,
    audience: str = "hypostar-verification",
    issuer: str = "hypostar-internal",
    ttl_seconds: int = 60,
    now: int | None = None,
    jti: str | None = None,
) -> str:
    if not _IDENTIFIER.fullmatch(session_id):
        raise SubjectAssertionError("session_id must be a non-empty identifier")
    if not 1 <= ttl_seconds <= _MAX_ASSERTION_TTL_SECONDS:
        raise SubjectAssertionError("subject assertion TTL must be between 1 and 300 seconds")
    issued_at = int(time.time()) if now is None else now
    if isinstance(issued_at, bool) or not isinstance(issued_at, int):
        raise SubjectAssertionError("now must be an integer timestamp")
    token_id = jti or uuid.uuid4().hex
    if not _IDENTIFIER.fullmatch(token_id):
        raise SubjectAssertionError("jti must be a non-empty identifier")
    payload = {
        "typ": "hypostar-subject+jwt",
        "iss": issuer,
        "aud": audience,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": token_id,
        "session_id": session_id,
        "identity": identity.model_dump(mode="json"),
        "auth_context": dict(auth_context or {}),
    }
    encoded = _b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    signature = hmac.new(_key_bytes(signing_key), encoded.encode("ascii"), hashlib.sha256).digest()
    token = f"{encoded}.{_b64encode(signature)}"
    if len(token) > _MAX_ASSERTION_BYTES:
        raise SubjectAssertionError("subject assertion is too large")
    return token


def verify_subject_assertion(
    token: str,
    signing_key: str | bytes,
    *,
    now: int | None = None,
    audience: str = "hypostar-verification",
    issuer: str = "hypostar-internal",
) -> VerifiedSubject:
    if not isinstance(token, str) or not token or len(token) > _MAX_ASSERTION_BYTES:
        raise SubjectAssertionError("subject assertion is missing or too large")
    parts = token.split(".")
    if len(parts) != 2:
        raise SubjectAssertionError("subject assertion must have two components")
    encoded, signature_text = parts
    try:
        encoded_bytes = encoded.encode("ascii")
    except UnicodeEncodeError as exc:
        raise SubjectAssertionError("subject assertion encoding is invalid") from exc
    expected_signature = hmac.new(_key_bytes(signing_key), encoded_bytes, hashlib.sha256).digest()
    supplied_signature = _b64decode(signature_text)
    if not hmac.compare_digest(expected_signature, supplied_signature):
        raise SubjectAssertionError("subject assertion signature is invalid")
    try:
        payload = json.loads(_b64decode(encoded))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SubjectAssertionError("subject assertion payload is invalid") from exc
    if not isinstance(payload, dict) or payload.get("typ") != "hypostar-subject+jwt":
        raise SubjectAssertionError("subject assertion type is invalid")
    if payload.get("iss") != issuer or payload.get("aud") != audience:
        raise SubjectAssertionError("subject assertion issuer or audience is invalid")

    current_time = int(time.time()) if now is None else now
    issued_at, not_before, expires_at = payload.get("iat"), payload.get("nbf"), payload.get("exp")
    if any(isinstance(value, bool) or not isinstance(value, int) for value in (issued_at, not_before, expires_at)):
        raise SubjectAssertionError("subject assertion timestamps are invalid")
    if not_before > current_time or issued_at > current_time or expires_at <= current_time:
        raise SubjectAssertionError("subject assertion is not currently valid")
    if not issued_at <= not_before < expires_at:
        raise SubjectAssertionError("subject assertion validity window is invalid")
    if expires_at <= issued_at or expires_at - issued_at > _MAX_ASSERTION_TTL_SECONDS:
        raise SubjectAssertionError("subject assertion lifetime is invalid")

    session_id = payload.get("session_id")
    token_id = payload.get("jti")
    if not isinstance(session_id, str) or not _IDENTIFIER.fullmatch(session_id):
        raise SubjectAssertionError("subject assertion session_id is invalid")
    if not isinstance(token_id, str) or not _IDENTIFIER.fullmatch(token_id):
        raise SubjectAssertionError("subject assertion jti is invalid")
    if not isinstance(payload.get("auth_context", {}), dict):
        raise SubjectAssertionError("subject assertion auth_context is invalid")
    try:
        identity = SubjectIdentity.model_validate(payload.get("identity"))
    except ValidationError as exc:
        raise SubjectAssertionError("subject assertion identity is invalid") from exc
    return VerifiedSubject(
        identity=identity,
        session_id=session_id,
        jti=token_id,
        issued_at=issued_at,
        expires_at=expires_at,
        auth_context=payload.get("auth_context", {}),
    )
