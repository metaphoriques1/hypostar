import json
import os
import unittest

from security_controls import VerificationSecurityMiddleware


class SecurityMiddlewareTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.original_environment = os.environ.get("BEHAVIORAL_VERIFIER_ENV")
        self.original_key = os.environ.get("BEHAVIORAL_VERIFIER_API_KEY")
        os.environ.pop("BEHAVIORAL_VERIFIER_ENV", None)
        os.environ.pop("BEHAVIORAL_VERIFIER_API_KEY", None)
        self.endpoint_calls = 0

    async def asyncTearDown(self):
        if self.original_environment is None:
            os.environ.pop("BEHAVIORAL_VERIFIER_ENV", None)
        else:
            os.environ["BEHAVIORAL_VERIFIER_ENV"] = self.original_environment
        if self.original_key is None:
            os.environ.pop("BEHAVIORAL_VERIFIER_API_KEY", None)
        else:
            os.environ["BEHAVIORAL_VERIFIER_API_KEY"] = self.original_key

    async def endpoint(self, scope, receive, send):
        self.endpoint_calls += 1
        message = await receive()
        response = {"received_bytes": len(message.get("body", b""))}
        body = json.dumps(response).encode("utf-8")
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})

    async def request(self, middleware, headers=None, body=b"{}", client="127.0.0.1"):
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/verify",
            "raw_path": b"/verify",
            "query_string": b"",
            "root_path": "",
            "headers": list((headers or {}).items()),
            "client": (client, 12345),
            "server": ("testserver", 80),
            "state": {},
        }
        messages = [{"type": "http.request", "body": body, "more_body": False}]
        sent = []

        async def receive():
            return messages.pop(0) if messages else {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await middleware(scope, receive, send)
        status = next(item["status"] for item in sent if item["type"] == "http.response.start")
        response_body = next(item.get("body", b"") for item in sent if item["type"] == "http.response.body")
        response_headers = dict(next(item["headers"] for item in sent if item["type"] == "http.response.start"))
        return status, json.loads(response_body), response_headers

    async def test_production_without_key_fails_closed(self):
        os.environ["BEHAVIORAL_VERIFIER_ENV"] = "production"
        middleware = VerificationSecurityMiddleware(self.endpoint)
        status, body, _ = await self.request(middleware)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"]["code"], "authentication_not_configured")
        self.assertEqual(self.endpoint_calls, 0)

    async def test_missing_and_invalid_credentials_are_rejected(self):
        os.environ["BEHAVIORAL_VERIFIER_API_KEY"] = "test-secret-value"
        middleware = VerificationSecurityMiddleware(self.endpoint)
        missing_status, _, _ = await self.request(middleware)
        invalid_status, _, _ = await self.request(middleware, {b"authorization": b"Bearer wrong"})
        self.assertEqual((missing_status, invalid_status), (401, 401))
        self.assertEqual(self.endpoint_calls, 0)

    async def test_valid_credential_reaches_endpoint(self):
        os.environ["BEHAVIORAL_VERIFIER_API_KEY"] = "test-secret-value"
        middleware = VerificationSecurityMiddleware(self.endpoint)
        status, body, headers = await self.request(middleware, {b"authorization": b"Bearer test-secret-value"})
        self.assertEqual(status, 200)
        self.assertEqual(body["received_bytes"], 2)
        self.assertIn(b"x-request-id", headers)
        self.assertEqual(self.endpoint_calls, 1)

    async def test_request_body_limit_is_enforced(self):
        middleware = VerificationSecurityMiddleware(self.endpoint, max_body_bytes=3)
        status, body, _ = await self.request(middleware, body=b"1234")
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "request_too_large")
        self.assertEqual(self.endpoint_calls, 0)

    async def test_rate_limit_and_overload_are_explicit(self):
        middleware = VerificationSecurityMiddleware(self.endpoint, requests_per_minute=1)
        first_status, _, _ = await self.request(middleware)
        rate_status, rate_body, _ = await self.request(middleware)
        self.assertEqual(first_status, 200)
        self.assertEqual(rate_status, 429)
        self.assertEqual(rate_body["error"]["code"], "rate_limit_exceeded")

        overload_middleware = VerificationSecurityMiddleware(self.endpoint, max_concurrent=1)
        await overload_middleware._slots.acquire()
        try:
            overload_status, overload_body, _ = await self.request(overload_middleware)
        finally:
            overload_middleware._slots.release()
        self.assertEqual(overload_status, 503)
        self.assertEqual(overload_body["error"]["code"], "verification_overloaded")


if __name__ == "__main__":
    unittest.main()
