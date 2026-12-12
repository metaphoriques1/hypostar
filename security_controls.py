import asyncio
import hmac
import json
import logging
import math
import os
import re
import sqlite3
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from src.verifier.identity import SubjectAssertionError, verify_subject_assertion
from src.verifier.revocation import RevocationRegistry


logger = logging.getLogger("behavioral_verifier.security")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def positive_int_env(
    name: str,
    default: int,
    *,
    minimum: int = 1,
    maximum: int = 1_000_000,
) -> int:
    """Read a bounded positive integer; invalid explicit config fails startup."""
    raw = os.getenv(name)
    if raw is None:
        value = default
    else:
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValueError(f"{name} must be an integer.") from exc
    if isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be in [{minimum}, {maximum}].")
    return value


def bounded_float_env(name: str, default: float, *, minimum: float, maximum: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        value = default
    else:
        try:
            value = float(raw)
        except ValueError as exc:
            raise ValueError(f"{name} must be numeric.") from exc
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be finite and in [{minimum}, {maximum}].")
    return float(value)


@dataclass(frozen=True)
class SecuritySettings:
    max_body_bytes: int = 40000
    body_idle_timeout_seconds: float = 2.0
    body_total_timeout_seconds: float = 10.0
    requests_per_minute: int = 30
    max_concurrent: int = 2
    admission_timeout_seconds: float = 0.05
    max_rate_clients: int = 4096

    def __post_init__(self) -> None:
        bounds = {
            "max_body_bytes": (self.max_body_bytes, 1, 1_048_576),
            "requests_per_minute": (self.requests_per_minute, 1, 10_000),
            "max_concurrent": (self.max_concurrent, 1, 64),
            "max_rate_clients": (self.max_rate_clients, 16, 100_000),
        }
        for name, (value, minimum, maximum) in bounds.items():
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}].")
        for name, value, maximum in (
            ("body_idle_timeout_seconds", self.body_idle_timeout_seconds, 30.0),
            ("body_total_timeout_seconds", self.body_total_timeout_seconds, 120.0),
            ("admission_timeout_seconds", self.admission_timeout_seconds, 10.0),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.01 <= value <= maximum:
                raise ValueError(f"{name} must be in [0.01, {maximum}].")

    @classmethod
    def from_environment(cls) -> "SecuritySettings":
        return cls(
            max_body_bytes=positive_int_env("BEHAVIORAL_VERIFIER_MAX_BODY_BYTES", 40000, maximum=1_048_576),
            body_idle_timeout_seconds=bounded_float_env("BEHAVIORAL_VERIFIER_BODY_IDLE_TIMEOUT_SECONDS", 2.0, minimum=0.01, maximum=30.0),
            body_total_timeout_seconds=bounded_float_env("BEHAVIORAL_VERIFIER_BODY_TOTAL_TIMEOUT_SECONDS", 10.0, minimum=0.01, maximum=120.0),
            requests_per_minute=positive_int_env("BEHAVIORAL_VERIFIER_RATE_PER_MINUTE", 30, maximum=10_000),
            max_concurrent=positive_int_env("BEHAVIORAL_VERIFIER_MAX_CONCURRENT", 2, maximum=64),
            admission_timeout_seconds=bounded_float_env("BEHAVIORAL_VERIFIER_ADMISSION_TIMEOUT_SECONDS", 0.05, minimum=0.01, maximum=10.0),
            max_rate_clients=positive_int_env("BEHAVIORAL_VERIFIER_MAX_RATE_CLIENTS", 4096, minimum=16, maximum=100_000),
        )


class VerificationSecurityMiddleware:
    """Bound and authenticate verification requests without trusting proxy headers."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        settings: SecuritySettings | None = None,
        max_body_bytes: int | None = None,
        body_idle_timeout_seconds: float | None = None,
        body_total_timeout_seconds: float | None = None,
        requests_per_minute: int | None = None,
        max_concurrent: int | None = None,
        admission_timeout_seconds: float | None = None,
        max_rate_clients: int | None = None,
        protected_paths: tuple[str, ...] = ("/verify", "/demo/execute"),
        revocation_registry: RevocationRegistry | None = None,
    ) -> None:
        base = settings or SecuritySettings()
        self.settings = SecuritySettings(
            max_body_bytes=max_body_bytes if max_body_bytes is not None else base.max_body_bytes,
            body_idle_timeout_seconds=body_idle_timeout_seconds if body_idle_timeout_seconds is not None else base.body_idle_timeout_seconds,
            body_total_timeout_seconds=body_total_timeout_seconds if body_total_timeout_seconds is not None else base.body_total_timeout_seconds,
            requests_per_minute=requests_per_minute if requests_per_minute is not None else base.requests_per_minute,
            max_concurrent=max_concurrent if max_concurrent is not None else base.max_concurrent,
            admission_timeout_seconds=admission_timeout_seconds if admission_timeout_seconds is not None else base.admission_timeout_seconds,
            max_rate_clients=max_rate_clients if max_rate_clients is not None else base.max_rate_clients,
        )
        self.app = app
        self.max_body_bytes = self.settings.max_body_bytes
        self.requests_per_minute = self.settings.requests_per_minute
        self.protected_paths = frozenset(protected_paths)
        self.revocations = revocation_registry or RevocationRegistry(
            os.getenv("BEHAVIORAL_VERIFIER_STATE_DB", ":memory:")
        )
        self._slots = asyncio.Semaphore(self.settings.max_concurrent)
        self._rates: OrderedDict[str, tuple[int, int]] = OrderedDict()

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[dict[str, Any]]], send: Callable[..., Awaitable[None]]) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("path") not in self.protected_paths
            or scope.get("method") != "POST"
        ):
            await self.app(scope, receive, send)
            return

        started = time.monotonic()
        request_id = self._request_id(scope)
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        grouped_headers: dict[bytes, list[bytes]] = {}
        for key, value in scope.get("headers", []):
            grouped_headers.setdefault(key.lower(), []).append(value)

        async def respond(status: int, code: str, message: str) -> None:
            body = json.dumps({"error": {"code": code, "message": message}, "request_id": request_id}).encode("utf-8")
            await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii")), (b"x-request-id", request_id.encode("ascii"))]})
            await send({"type": "http.response.body", "body": body})

        async def send_with_request_id(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response_headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() != b"x-request-id"
                ]
                response_headers.append((b"x-request-id", request_id.encode("ascii")))
                message["headers"] = response_headers
            await send(message)

        configured_key = os.getenv("BEHAVIORAL_VERIFIER_API_KEY", "")
        subject_signing_key = os.getenv("BEHAVIORAL_VERIFIER_SUBJECT_SIGNING_KEY", "")
        environment = os.getenv("BEHAVIORAL_VERIFIER_ENV", "development").lower()
        production = environment in {"production", "prod"}
        if production and not (configured_key or subject_signing_key):
            self._log(request_id, "auth_configuration_missing", 503, started, 0)
            await respond(503, "authentication_not_configured", "Verification is unavailable because authentication is not configured.")
            return
        authorization_headers = grouped_headers.get(b"authorization", [])
        if len(authorization_headers) > 1:
            self._log(request_id, "authentication_failed", 401, started, 0)
            await respond(401, "unauthorized", "A valid bearer token is required.")
            return
        if configured_key:
            authorization = authorization_headers[0].decode("latin-1") if authorization_headers else ""
            supplied = authorization[7:] if authorization.startswith("Bearer ") else ""
            if not hmac.compare_digest(supplied, configured_key):
                self._log(request_id, "authentication_failed", 401, started, 0)
                await respond(401, "unauthorized", "A valid bearer token is required.")
                return
            state["principal_id"] = os.getenv("BEHAVIORAL_VERIFIER_PRINCIPAL_ID", "service")
        else:
            state["principal_id"] = "local-development"

        assertion_headers = grouped_headers.get(b"x-hypostar-subject-assertion", [])
        if len(assertion_headers) > 1:
            self._log(request_id, "subject_assertion_failed", 401, started, 0)
            await respond(401, "invalid_subject_assertion", "A single valid subject assertion is required.")
            return
        if assertion_headers:
            if not subject_signing_key:
                self._log(request_id, "subject_signing_not_configured", 503, started, 0)
                await respond(503, "subject_authentication_not_configured", "Subject authentication is unavailable.")
                return
            try:
                assertion = verify_subject_assertion(
                    assertion_headers[0].decode("latin-1"),
                    subject_signing_key,
                )
                self.revocations.verify_current(assertion)
            except (SubjectAssertionError, PermissionError, UnicodeDecodeError):
                self._log(request_id, "subject_assertion_failed", 401, started, 0)
                await respond(401, "invalid_subject_assertion", "The subject assertion is invalid, expired, or revoked.")
                return
            except sqlite3.Error:
                self._log(request_id, "revocation_store_unavailable", 503, started, 0)
                await respond(503, "revocation_store_unavailable", "Subject authorization is unavailable.")
                return
            state["subject_identity"] = assertion.identity
            state["trusted_auth_context"] = dict(assertion.auth_context)
            state["session_id"] = assertion.session_id
            state["subject_jti"] = assertion.jti
            state["subject_expires_at"] = assertion.expires_at
            state["principal_id"] = assertion.identity.subject_id
        elif production:
            self._log(request_id, "subject_assertion_missing", 401, started, 0)
            await respond(401, "subject_assertion_required", "A signed subject assertion is required.")
            return

        content_lengths = grouped_headers.get(b"content-length", [])
        transfer_encodings = grouped_headers.get(b"transfer-encoding", [])
        if len(content_lengths) > 1 or len(transfer_encodings) > 1 or (content_lengths and transfer_encodings):
            self._log(request_id, "invalid_request_framing", 400, started, 0)
            await respond(400, "invalid_request_framing", "Request framing headers are ambiguous.")
            return

        declared_length: int | None = None
        if content_lengths:
            try:
                length_text = content_lengths[0].decode("ascii")
                if not length_text.isdigit() or len(length_text) > 10:
                    raise ValueError
                declared_length = int(length_text)
            except (UnicodeDecodeError, ValueError):
                self._log(request_id, "invalid_content_length", 400, started, 0)
                await respond(400, "invalid_content_length", "Content-Length must be a non-negative decimal integer.")
                return
            if declared_length > self.max_body_bytes:
                self._log(request_id, "body_too_large", 413, started, declared_length)
                await respond(413, "request_too_large", "Request body exceeds the configured limit.")
                return

        if transfer_encodings:
            transfer_encoding = transfer_encodings[0].decode("latin-1").lower().strip()
            if transfer_encoding != "chunked":
                self._log(request_id, "invalid_request_framing", 400, started, 0)
                await respond(400, "invalid_request_framing", "Unsupported Transfer-Encoding.")
                return

        client = scope.get("client") or ("unknown", 0)
        client_key = str(client[0])
        if not self._allow_rate(client_key):
            self._log(request_id, "rate_limited", 429, started, 0)
            await respond(429, "rate_limit_exceeded", "Too many verification requests.")
            return

        try:
            await asyncio.wait_for(self._slots.acquire(), timeout=self.settings.admission_timeout_seconds)
        except asyncio.TimeoutError:
            self._log(request_id, "verification_overloaded", 503, started, 0)
            await respond(503, "verification_overloaded", "Verification capacity is currently exhausted.")
            return

        slot_acquired = True
        body = bytearray()
        status = 500
        try:
            body_started = time.monotonic()
            more_body = True
            while more_body:
                remaining = self.settings.body_total_timeout_seconds - (time.monotonic() - body_started)
                receive_timeout = min(self.settings.body_idle_timeout_seconds, remaining)
                if receive_timeout <= 0:
                    self._log(request_id, "body_read_timeout", 408, started, len(body))
                    await respond(408, "request_body_timeout", "Request body was not received in time.")
                    return
                try:
                    message = await asyncio.wait_for(receive(), timeout=receive_timeout)
                except asyncio.TimeoutError:
                    self._log(request_id, "body_read_timeout", 408, started, len(body))
                    await respond(408, "request_body_timeout", "Request body was not received in time.")
                    return
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    continue
                chunk = message.get("body", b"")
                if not isinstance(chunk, bytes):
                    self._log(request_id, "invalid_request_body", 400, started, len(body))
                    await respond(400, "invalid_request_body", "Request body framing is invalid.")
                    return
                if len(body) + len(chunk) > self.max_body_bytes:
                    self._log(request_id, "body_too_large", 413, started, len(body) + len(chunk))
                    await respond(413, "request_too_large", "Request body exceeds the configured limit.")
                    return
                body.extend(chunk)
                more_body = bool(message.get("more_body", False))

            if declared_length is not None and len(body) != declared_length:
                self._log(request_id, "content_length_mismatch", 400, started, len(body))
                await respond(400, "content_length_mismatch", "Content-Length does not match the received body.")
                return

            replayed = False

            async def replay_body() -> dict[str, Any]:
                nonlocal replayed
                if replayed:
                    return {"type": "http.request", "body": b"", "more_body": False}
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            async def capture_status(message: dict[str, Any]) -> None:
                nonlocal status
                if message["type"] == "http.response.start":
                    status = message["status"]
                await send_with_request_id(message)

            await self.app(scope, replay_body, capture_status)
        finally:
            if slot_acquired:
                self._slots.release()
            self._log(request_id, "verification_request", status, started, len(body))

    def _request_id(self, scope: dict[str, Any]) -> str:
        candidates = [
            value for key, value in scope.get("headers", [])
            if key.lower() == b"x-request-id"
        ]
        if len(candidates) == 1:
            candidate = candidates[0].decode("latin-1")
            if _REQUEST_ID.fullmatch(candidate):
                return candidate
        return uuid.uuid4().hex

    def _allow_rate(self, client: str) -> bool:
        now = int(time.monotonic() // 60)
        count, window = self._rates.get(client, (0, now))
        if window != now:
            count = 0
        if count >= self.requests_per_minute:
            self._rates.move_to_end(client, last=True)
            return False
        self._rates[client] = (count + 1, now)
        self._rates.move_to_end(client, last=True)
        while len(self._rates) > self.settings.max_rate_clients:
            self._rates.popitem(last=False)
        return True

    @staticmethod
    def _log(request_id: str, event: str, status: int, started: float, body_bytes: int) -> None:
        logger.info(json.dumps({"event": event, "request_id": request_id, "status": status, "latency_ms": round((time.monotonic() - started) * 1000, 2), "input_bytes": body_bytes}, separators=(",", ":")))
