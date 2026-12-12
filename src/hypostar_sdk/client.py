from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import httpx
from pydantic import ValidationError

from ._compat import SignedDecisionToken


class HypostarClientError(RuntimeError):
    """Base error for verifier transport and response failures."""


class HypostarDenied(HypostarClientError):
    """Raised when Hypostar does not authorize the proposed tool call."""


class HypostarClient:
    """Async client for obtaining short-lived, action-bound Hypostar decisions."""

    def __init__(
        self,
        base_url: str,
        *,
        subject_assertion: str | None = None,
        subject_assertion_provider: Callable[[], str | Awaitable[str]] | None = None,
        api_key: str | None = None,
        timeout: float = 100.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an HTTP(S) URL")
        if subject_assertion and subject_assertion_provider:
            raise ValueError("provide subject_assertion or subject_assertion_provider, not both")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.subject_assertion = subject_assertion
        self.subject_assertion_provider = subject_assertion_provider
        self.timeout = timeout
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=timeout)
        self._headers: dict[str, str] = {}
        if api_key:
            self._headers["Authorization"] = f"Bearer {api_key}"

    async def verify(
        self,
        request: Mapping[str, Any],
        *,
        subject_assertion: str | None = None,
    ) -> SignedDecisionToken:
        """POST a VerifyRequest and return its signed executable decision token."""
        assertion = subject_assertion if subject_assertion is not None else self.subject_assertion
        if assertion is None and self.subject_assertion_provider is not None:
            assertion = self.subject_assertion_provider()
            if inspect.isawaitable(assertion):
                assertion = await assertion
        if not isinstance(assertion, str) or not assertion:
            raise HypostarClientError("A current signed subject assertion is required.")
        headers = {
            **self._headers,
            "X-Hypostar-Subject-Assertion": assertion,
        }
        try:
            response = await self._client.post(
                f"{self.base_url}/verify",
                json=dict(request),
                headers=headers,
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            raise HypostarClientError("Hypostar verification request failed.") from exc
        if response.status_code != 200:
            raise HypostarClientError(f"Hypostar verification returned HTTP {response.status_code}.")
        try:
            result = response.json()
        except ValueError as exc:
            raise HypostarClientError("Hypostar returned an invalid response.") from exc
        if not isinstance(result, dict):
            raise HypostarClientError("Hypostar returned an invalid response.")
        if result.get("authorized") is not True or result.get("action") != "ALLOW":
            reason = result.get("reason")
            message = reason if isinstance(reason, str) and reason else "Hypostar denied the tool call."
            raise HypostarDenied(message)
        try:
            return SignedDecisionToken.model_validate(result.get("signed_decision_token"))
        except (ValidationError, TypeError, ValueError) as exc:
            raise HypostarClientError("Hypostar did not return a valid signed decision token.") from exc

    async def execute(
        self,
        request: Mapping[str, Any],
        *,
        subject_assertion: str | None = None,
    ) -> Mapping[str, Any]:
        """Submit a signed decision and exact action to the mandatory execution gateway."""
        assertion = subject_assertion if subject_assertion is not None else self.subject_assertion
        if assertion is None and self.subject_assertion_provider is not None:
            assertion = self.subject_assertion_provider()
            if inspect.isawaitable(assertion):
                assertion = await assertion
        if not isinstance(assertion, str) or not assertion:
            raise HypostarClientError("A current signed subject assertion is required.")
        try:
            response = await self._client.post(
                f"{self.base_url}/v1/execute",
                json=dict(request),
                headers={
                    **self._headers,
                    "X-Hypostar-Subject-Assertion": assertion,
                },
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            raise HypostarClientError("Hypostar execution request failed.") from exc
        if response.status_code != 200:
            try:
                body = response.json()
            except ValueError:
                body = {}
            detail = body.get("detail") if isinstance(body, dict) else None
            message = detail if isinstance(detail, str) else f"Hypostar execution returned HTTP {response.status_code}."
            raise HypostarDenied(message)
        try:
            result = response.json()
        except ValueError as exc:
            raise HypostarClientError("Hypostar returned an invalid execution response.") from exc
        if not isinstance(result, dict) or not isinstance(result.get("status"), str):
            raise HypostarClientError("Hypostar returned an invalid execution response.")
        return result

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> HypostarClient:  # noqa: PYI034
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()
