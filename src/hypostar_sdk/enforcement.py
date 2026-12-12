from __future__ import annotations

import inspect
import sqlite3
from collections.abc import Callable, Mapping
from functools import wraps
from typing import Any, TypeVar

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import ValidationError

from ._compat import (
    AuditEvent,
    AuthorizationError,
    Ed25519Keyring,
    OneUseStore,
    SignedDecisionToken,
    canonical_action_hash,
)

F = TypeVar("F", bound=Callable[..., Any])


def _public_keyring(
    public_keys: Mapping[str, bytes | str | Ed25519PublicKey],
) -> Ed25519Keyring:
    """Construct a verifier-only keyring; private-key material is never accepted."""
    loaded_keys: dict[str, Ed25519PublicKey] = {}
    for kid, key in public_keys.items():
        if not isinstance(kid, str) or not kid:
            raise ValueError("public key ids must be non-empty strings")
        if isinstance(key, Ed25519PublicKey):
            loaded_keys[kid] = key
            continue
        if isinstance(key, str):
            pem = key.encode("utf-8")
        elif isinstance(key, bytes):
            pem = key
        else:
            raise TypeError("public keys must be PEM-encoded strings or bytes")
        if b"PRIVATE KEY" in pem:
            raise ValueError("private keys are not accepted by ToolEnforcer")
        loaded = load_pem_public_key(pem)
        if not isinstance(loaded, Ed25519PublicKey):
            raise TypeError(f"{kid} is not an Ed25519 public key")
        loaded_keys[kid] = loaded
    if not loaded_keys:
        raise ValueError("at least one Ed25519 public key is required")
    return Ed25519Keyring(loaded_keys)


class ToolEnforcer:
    """Verifies signed decision tokens and atomically consumes their grant and JTI."""

    def __init__(
        self,
        *,
        public_keys: Mapping[str, bytes | str | Ed25519PublicKey],
        replay_store: OneUseStore,
        audit: Any | None = None,
    ) -> None:
        if not callable(getattr(replay_store, "consume_many", None)):
            raise TypeError("replay_store must support atomic consume_many")
        self._keyring = _public_keyring(public_keys)
        self._replay_store = replay_store
        self._audit = audit

    def authorize(
        self,
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        signed_token: SignedDecisionToken | Mapping[str, Any] | None,
    ) -> SignedDecisionToken:
        if signed_token is None:
            raise AuthorizationError("Hypostar decision token is required.")
        try:
            token = (
                signed_token
                if isinstance(signed_token, SignedDecisionToken)
                else SignedDecisionToken.model_validate(signed_token)
            )
            verified = self._keyring.verify_decision(token)
        except (AuthorizationError, ValidationError, TypeError, ValueError) as exc:
            raise AuthorizationError("Hypostar decision token is invalid or expired.") from exc
        if verified.tool_name != tool_name:
            raise AuthorizationError("Hypostar decision token is bound to a different tool.")
        if verified.action_hash != canonical_action_hash(tool_name, arguments):
            raise AuthorizationError("Hypostar decision token action hash does not match the tool arguments.")
        entries = (
            ("hypostar-grant", verified.grant_id, verified.expires_at),
            ("hypostar-decision", verified.jti, verified.expires_at),
        )
        try:
            consumed = self._replay_store.consume_many(entries)
        except sqlite3.Error as exc:
            raise AuthorizationError("Hypostar replay protection is unavailable.") from exc
        if not consumed:
            raise AuthorizationError("Hypostar decision token or grant has already been used.")
        if self._audit is not None:
            try:
                self._audit.record(
                    AuditEvent(
                        reason_code="downstream_tool_authorized",
                        request_id=verified.decision_id,
                        subject_id=verified.subject_id,
                        tool_name=tool_name,
                        args_sha256=verified.action_hash,
                        decision="ALLOW",
                        authorized=True,
                    )
                )
            except sqlite3.Error as exc:
                raise AuthorizationError("Hypostar authorization audit is unavailable.") from exc
        return token


def _extract_token(
    metadata: Any,
    explicit: Any,
) -> Any:
    metadata_token = metadata.get("hypostar_token") if isinstance(metadata, Mapping) else None
    if explicit is not None and metadata_token is not None:
        try:
            explicit_token = SignedDecisionToken.model_validate(explicit)
            metadata_signed_token = SignedDecisionToken.model_validate(metadata_token)
        except (ValidationError, TypeError, ValueError) as exc:
            raise AuthorizationError("multiple or invalid Hypostar decision tokens were supplied.") from exc
        if explicit_token != metadata_signed_token:
            raise AuthorizationError("conflicting Hypostar decision tokens were supplied.")
    return explicit if explicit is not None else metadata_token


def _tool_arguments(
    signature: inspect.Signature,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
    *,
    excluded_parameters: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    try:
        bound = signature.bind(*args, **kwargs)
    except TypeError as exc:
        raise AuthorizationError("tool arguments do not match the protected tool signature.") from exc
    bound.apply_defaults()
    values: dict[str, Any] = {}
    parameters = list(signature.parameters.values())
    for index, parameter in enumerate(parameters):
        if index == 0 and parameter.name in {"self", "cls"}:
            continue
        if parameter.name in excluded_parameters:
            continue
        if parameter.kind == inspect.Parameter.VAR_POSITIONAL:
            raise AuthorizationError("protected tools cannot use variadic positional arguments.")
        if parameter.kind == inspect.Parameter.VAR_KEYWORD:
            extra = bound.arguments.get(parameter.name, {})
            if not isinstance(extra, Mapping):
                raise AuthorizationError("protected tool keyword arguments are invalid.")
            values.update(extra)
        elif parameter.name in bound.arguments:
            values[parameter.name] = bound.arguments[parameter.name]
    return values


def protected_tool(
    *,
    public_keys: Mapping[str, bytes | str | Ed25519PublicKey],
    replay_store: OneUseStore,
    audit: Any | None = None,
    tool_name: str | None = None,
    context_parameter: str | None = None,
) -> Callable[[F], F]:
    """Guard a downstream handler; metadata is removed before calling the tool body."""
    enforcer = ToolEnforcer(public_keys=public_keys, replay_store=replay_store, audit=audit)

    def decorate(function: F) -> F:
        name = tool_name or function.__name__
        signature = inspect.signature(function)
        if context_parameter is not None and context_parameter not in signature.parameters:
            raise ValueError("context_parameter must name a parameter in the protected tool signature")

        @wraps(function)
        async def protected(*args: Any, **kwargs: Any) -> Any:
            call_kwargs = dict(kwargs)
            metadata = call_kwargs.pop("_meta", None)
            explicit_token = call_kwargs.pop("hypostar_token", None)
            if metadata is None and context_parameter is not None:
                context = call_kwargs.get(context_parameter)
                request_context = getattr(context, "request_context", context)
                metadata = getattr(request_context, "meta", None)
            token = _extract_token(metadata, explicit_token)
            excluded = frozenset({context_parameter}) if context_parameter is not None else frozenset()
            arguments = _tool_arguments(
                signature,
                args,
                call_kwargs,
                excluded_parameters=excluded,
            )
            enforcer.authorize(tool_name=name, arguments=arguments, signed_token=token)
            result = function(*args, **call_kwargs)
            if inspect.isawaitable(result):
                return await result
            return result

        return protected  # type: ignore[return-value]

    return decorate
