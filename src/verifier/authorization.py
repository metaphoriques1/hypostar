from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .policy_models import parse_money


class AuthorizationError(PermissionError):
    pass


class AuthorizationGrant(BaseModel):
    grant_id: str = Field(min_length=1, max_length=128)
    issuer: str = Field(min_length=1, max_length=128)
    subject_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    resource_id: str | None = None
    recipient: str | None = None
    amount: Decimal | None = None
    currency: str | None = None
    approved_arguments_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)
    nonce: str = Field(min_length=16, max_length=128)
    jti: str = Field(min_length=16, max_length=128)
    approval_method: str = Field(min_length=1, max_length=64)

    model_config = ConfigDict(extra="forbid", frozen=True)

    @field_validator("amount")
    @classmethod
    def finite_amount(cls, value: Decimal | None) -> Decimal | None:
        if value is not None and (not value.is_finite() or value < 0):
            raise ValueError("grant amount must be finite and non-negative")
        return value

    def is_valid_at(self, now: int | None = None, max_lifetime: int = 300) -> bool:
        current = int(time.time()) if now is None else now
        return self.issued_at <= current < self.expires_at and 0 < self.expires_at - self.issued_at <= max_lifetime


class SignedAuthorizationGrant(BaseModel):
    grant: AuthorizationGrant
    kid: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=256)

    model_config = ConfigDict(extra="forbid", frozen=True)


class DecisionToken(BaseModel):
    decision_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    action_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    tool_name: str
    resource_id: str | None
    tenant_id: str
    subject_id: str
    policy_id: str
    policy_version: str
    grant_id: str
    issued_at: int
    expires_at: int
    jti: str = Field(default_factory=lambda: uuid.uuid4().hex)

    model_config = ConfigDict(extra="forbid", frozen=True)

    def is_valid_at(self, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else now
        return self.issued_at <= current < self.expires_at and self.expires_at - self.issued_at <= 60


class SignedDecisionToken(BaseModel):
    token: DecisionToken
    kid: str
    signature: str

    model_config = ConfigDict(extra="forbid", frozen=True)


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str).encode("utf-8")


def canonical_action_hash(tool_name: str, arguments: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json({"tool_name": tool_name, "arguments": dict(arguments)})).hexdigest()


class Ed25519Keyring:
    """Rotatable key-id based Ed25519 signing and verification."""

    def __init__(
        self,
        public_keys: Mapping[str, Ed25519PublicKey],
        private_keys: Mapping[str, Ed25519PrivateKey] | None = None,
    ) -> None:
        self._public = dict(public_keys)
        self._private = dict(private_keys or {})

    @classmethod
    def from_pem(
        cls,
        public_keys: Mapping[str, bytes],
        private_keys: Mapping[str, bytes] | None = None,
    ) -> "Ed25519Keyring":
        loaded_public: dict[str, Ed25519PublicKey] = {}
        loaded_private: dict[str, Ed25519PrivateKey] = {}
        for kid, raw in public_keys.items():
            key = serialization.load_pem_public_key(raw)
            if not isinstance(key, Ed25519PublicKey):
                raise ValueError(f"{kid} is not an Ed25519 public key")
            loaded_public[kid] = key
        for kid, raw in (private_keys or {}).items():
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(f"{kid} is not an Ed25519 private key")
            loaded_private[kid] = key
            loaded_public.setdefault(kid, key.public_key())
        return cls(loaded_public, loaded_private)

    @staticmethod
    def generate() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
        private = Ed25519PrivateKey.generate()
        return private, private.public_key()

    def sign_grant(self, grant: AuthorizationGrant, kid: str) -> SignedAuthorizationGrant:
        key = self._private.get(kid)
        if key is None:
            raise AuthorizationError("grant signing key is unavailable")
        signature = key.sign(_canonical_json(grant.model_dump(mode="json")))
        return SignedAuthorizationGrant(grant=grant, kid=kid, signature=signature.hex())

    def verify_grant(
        self,
        signed: SignedAuthorizationGrant,
        *,
        subject_id: str,
        tenant_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        issuer: str,
        currency: str | None = None,
        now: int | None = None,
    ) -> AuthorizationGrant:
        key = self._public.get(signed.kid)
        if key is None:
            raise AuthorizationError("grant key id is unknown")
        try:
            key.verify(bytes.fromhex(signed.signature), _canonical_json(signed.grant.model_dump(mode="json")))
        except (InvalidSignature, ValueError) as exc:
            raise AuthorizationError("grant signature is invalid") from exc
        grant = signed.grant
        if not grant.is_valid_at(now):
            raise AuthorizationError("grant is expired or has an invalid lifetime")
        if grant.issuer != issuer or grant.subject_id != subject_id or grant.tenant_id != tenant_id:
            raise AuthorizationError("grant principal, tenant, or issuer mismatch")
        if grant.tool_name != tool_name or grant.action != tool_name:
            raise AuthorizationError("grant action does not match the requested tool")
        if grant.approved_arguments_hash != canonical_action_hash(tool_name, arguments):
            raise AuthorizationError("action parameters differ from the approved grant")
        if grant.currency != currency:
            raise AuthorizationError("grant currency does not match the action")
        if grant.amount is not None:
            if currency is None or parse_money(arguments.get("amount"), currency) != grant.amount:
                raise AuthorizationError("grant amount does not match the action")
        if grant.recipient is not None and arguments.get("recipient") != grant.recipient:
            raise AuthorizationError("grant recipient does not match the action")
        if grant.resource_id is not None and arguments.get("resource_id") != grant.resource_id:
            raise AuthorizationError("grant resource does not match the action")
        return grant

    def sign_decision(self, token: DecisionToken, kid: str) -> SignedDecisionToken:
        key = self._private.get(kid)
        if key is None:
            raise AuthorizationError("decision signing key is unavailable")
        signature = key.sign(_canonical_json(token.model_dump(mode="json")))
        return SignedDecisionToken(token=token, kid=kid, signature=signature.hex())

    def verify_decision(self, signed: SignedDecisionToken, *, now: int | None = None) -> DecisionToken:
        key = self._public.get(signed.kid)
        if key is None:
            raise AuthorizationError("decision key id is unknown")
        try:
            key.verify(bytes.fromhex(signed.signature), _canonical_json(signed.token.model_dump(mode="json")))
        except (InvalidSignature, ValueError) as exc:
            raise AuthorizationError("decision token signature is invalid") from exc
        if not signed.token.is_valid_at(now):
            raise AuthorizationError("decision token is expired or invalid")
        return signed.token


def utc_timestamp() -> int:
    return int(datetime.now(timezone.utc).timestamp())
