import asyncio
import hmac
import json
import logging
import os
import re
import time
import uuid
from collections import defaultdict
from typing import Any, Awaitable, Callable


logger = logging.getLogger("behavioral_verifier.security")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def positive_int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 else default


class VerificationSecurityMiddleware:
    """Bound and authenticate verification requests without trusting proxy headers."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        max_body_bytes: int = 40000,
        requests_per_minute: int = 30,
        max_concurrent: int = 2,
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.requests_per_minute = requests_per_minute
        self._slots = asyncio.Semaphore(max_concurrent)
        self._rates: dict[str, tuple[int, int]] = defaultdict(lambda: (0, 0))

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[dict[str, Any]]], send: Callable[..., Awaitable[None]]) -> None:
        if scope.get("type") != "http" or scope.get("path") != "/verify" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        started = time.monotonic()
        request_id = self._request_id(scope)
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        headers = {key.lower(): value for key, value in scope.get("headers", [])}

        async def respond(status: int, code: str, message: str) -> None:
            body = json.dumps({"error": {"code": code, "message": message}, "request_id": request_id}).encode("utf-8")
            await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii")), (b"x-request-id", request_id.encode("ascii"))]})
            await send({"type": "http.response.body", "body": body})

        async def send_with_request_id(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                response_headers.append((b"x-request-id", request_id.encode("ascii")))
                message["headers"] = response_headers
            await send(message)

        configured_key = os.getenv("BEHAVIORAL_VERIFIER_API_KEY", "")
        environment = os.getenv("BEHAVIORAL_VERIFIER_ENV", "development").lower()
        if environment in {"production", "prod"} and not configured_key:
            self._log(request_id, "auth_configuration_missing", 503, started, 0)
            await respond(503, "authentication_not_configured", "Verification is unavailable because authentication is not configured.")
            return
        if configured_key:
            authorization = headers.get(b"authorization", b"").decode("latin-1")
            supplied = authorization[7:] if authorization.startswith("Bearer ") else ""
            if not hmac.compare_digest(supplied, configured_key):
                self._log(request_id, "authentication_failed", 401, started, 0)
                await respond(401, "unauthorized", "A valid bearer token is required.")
                return

        client = scope.get("client") or ("unknown", 0)
        client_key = str(client[0])
        if not self._allow_rate(client_key):
            self._log(request_id, "rate_limited", 429, started, 0)
            await respond(429, "rate_limit_exceeded", "Too many verification requests.")
            return

        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                if int(raw_length) > self.max_body_bytes:
                    self._log(request_id, "body_too_large", 413, started, int(raw_length))
                    await respond(413, "request_too_large", "Request body exceeds the configured limit.")
                    return
            except ValueError:
                await respond(400, "invalid_content_length", "Content-Length must be a valid integer.")
                return

        body = bytearray()
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_body_bytes:
                self._log(request_id, "body_too_large", 413, started, len(body))
                await respond(413, "request_too_large", "Request body exceeds the configured limit.")
                return
            more_body = message.get("more_body", False)

        async def replay_body() -> dict[str, Any]:
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        if self._slots.locked():
            self._log(request_id, "verification_overloaded", 503, started, len(body))
            await respond(503, "verification_overloaded", "Verification capacity is currently exhausted.")
            return

        await self._slots.acquire()
        status = 500
        try:
            async def capture_status(message: dict[str, Any]) -> None:
                nonlocal status
                if message["type"] == "http.response.start":
                    status = message["status"]
                await send_with_request_id(message)

            await self.app(scope, replay_body, capture_status)
        finally:
            self._slots.release()
            self._log(request_id, "verification_request", status, started, len(body))

    def _request_id(self, scope: dict[str, Any]) -> str:
        for key, value in scope.get("headers", []):
            if key.lower() == b"x-request-id":
                candidate = value.decode("latin-1")
                if _REQUEST_ID.fullmatch(candidate):
                    return candidate
        return uuid.uuid4().hex

    def _allow_rate(self, client: str) -> bool:
        now = int(time.monotonic() // 60)
        count, window = self._rates[client]
        if window != now:
            count = 0
        if count >= self.requests_per_minute:
            return False
        self._rates[client] = (count + 1, now)
        if len(self._rates) > 4096:
            self._rates.clear()
        return True

    @staticmethod
    def _log(request_id: str, event: str, status: int, started: float, body_bytes: int) -> None:
        logger.info(json.dumps({"event": event, "request_id": request_id, "status": status, "latency_ms": round((time.monotonic() - started) * 1000, 2), "input_bytes": body_bytes}, separators=(",", ":")))
