import json
import os
import unittest
import asyncio
import logging

from security_controls import SecuritySettings, VerificationSecurityMiddleware, bounded_float_env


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

    async def request(
        self,
        middleware,
        headers=None,
        body=b"{}",
        client="127.0.0.1",
        receive_delay=0.0,
        chunks=None,
    ):
        header_items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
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
            "headers": header_items,
            "client": (client, 12345),
            "server": ("testserver", 80),
            "state": {},
        }
        if chunks is None:
            messages = [{"type": "http.request", "body": body, "more_body": False}]
        else:
            messages = [
                {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
                for index, chunk in enumerate(chunks)
            ]
        sent = []

        async def receive():
            if receive_delay:
                await asyncio.sleep(receive_delay)
            return messages.pop(0) if messages else {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)

        await middleware(scope, receive, send)
        starts = [item for item in sent if item["type"] == "http.response.start"]
        if not starts:
            return None, None, []
        status = starts[0]["status"]
        response_body = next(item.get("body", b"") for item in sent if item["type"] == "http.response.body")
        response_headers = starts[0]["headers"]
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
        self.assertEqual(sum(name == b"x-request-id" for name, _ in headers), 1)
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

    async def test_declared_length_boundaries_and_mismatches(self):
        middleware = VerificationSecurityMiddleware(self.endpoint, max_body_bytes=3)
        exact_status, _, _ = await self.request(middleware, [(b"content-length", b"3")], body=b"123")
        over_status, _, _ = await self.request(middleware, body=b"1234")
        mismatch_status, _, _ = await self.request(middleware, [(b"content-length", b"1")], body=b"12")
        self.assertEqual(exact_status, 200)
        self.assertEqual(over_status, 413)
        self.assertEqual(mismatch_status, 400)

    async def test_invalid_and_ambiguous_framing_is_rejected(self):
        middleware = VerificationSecurityMiddleware(self.endpoint)
        for headers in (
            [(b"content-length", b"-1")],
            [(b"content-length", b"99999999999")],
            [(b"content-length", b"2"), (b"content-length", b"2")],
            [(b"content-length", b"2"), (b"transfer-encoding", b"chunked")],
        ):
            status, body, _ = await self.request(middleware, headers)
            self.assertEqual(status, 400)
            self.assertIn(body["error"]["code"], {"invalid_content_length", "invalid_request_framing"})

    async def test_slow_body_times_out_before_downstream(self):
        middleware = VerificationSecurityMiddleware(
            self.endpoint,
            body_idle_timeout_seconds=0.01,
            body_total_timeout_seconds=0.05,
        )
        status, body, _ = await self.request(middleware, receive_delay=0.05)
        self.assertEqual(status, 408)
        self.assertEqual(body["error"]["code"], "request_body_timeout")
        self.assertEqual(self.endpoint_calls, 0)

    async def test_total_body_deadline_covers_multiple_chunks(self):
        middleware = VerificationSecurityMiddleware(
            self.endpoint,
            body_idle_timeout_seconds=0.05,
            body_total_timeout_seconds=0.03,
        )
        status, body, _ = await self.request(middleware, receive_delay=0.02, chunks=[b"a", b"b"])
        self.assertEqual(status, 408)
        self.assertEqual(body["error"]["code"], "request_body_timeout")
        self.assertEqual(self.endpoint_calls, 0)

    async def test_competing_requests_get_bounded_admission(self):
        started = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def held_endpoint(scope, receive, send):
            nonlocal calls
            calls += 1
            await receive()
            started.set()
            await release.wait()
            payload = b"{}"
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": payload})

        middleware = VerificationSecurityMiddleware(
            held_endpoint,
            max_concurrent=1,
            admission_timeout_seconds=0.01,
        )
        first = asyncio.create_task(self.request(middleware))
        await started.wait()
        second_status, second_body, _ = await self.request(middleware)
        release.set()
        first_result = await first
        self.assertEqual(first_result[0], 200)
        self.assertEqual(second_status, 503)
        self.assertEqual(second_body["error"]["code"], "verification_overloaded")
        self.assertEqual(calls, 1)

    async def test_cancellation_and_downstream_exception_release_slot(self):
        entered = asyncio.Event()
        never = asyncio.Event()

        async def cancelled_endpoint(scope, receive, send):
            entered.set()
            await never.wait()

        middleware = VerificationSecurityMiddleware(cancelled_endpoint, max_concurrent=1)
        request_task = asyncio.create_task(self.request(middleware))
        await entered.wait()
        request_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await request_task
        self.assertEqual(middleware._slots._value, 1)

        async def raising_endpoint(scope, receive, send):
            raise RuntimeError("simulated downstream error")

        failing = VerificationSecurityMiddleware(raising_endpoint, max_concurrent=1)
        with self.assertRaisesRegex(RuntimeError, "simulated downstream"):
            await self.request(failing)
        self.assertEqual(failing._slots._value, 1)

    async def test_duplicate_request_ids_are_replaced_once(self):
        middleware = VerificationSecurityMiddleware(self.endpoint)
        status, _, headers = await self.request(
            middleware,
            [(b"x-request-id", b"first"), (b"x-request-id", b"second")],
        )
        ids = [value for name, value in headers if name == b"x-request-id"]
        self.assertEqual(status, 200)
        self.assertEqual(len(ids), 1)
        self.assertNotIn(ids[0], (b"first", b"second"))

    async def test_forwarded_for_does_not_change_rate_identity_and_map_is_bounded(self):
        middleware = VerificationSecurityMiddleware(
            self.endpoint,
            requests_per_minute=1,
            max_rate_clients=16,
        )
        first, _, _ = await self.request(middleware, [(b"x-forwarded-for", b"1.2.3.4")], client="proxy")
        second, _, _ = await self.request(middleware, [(b"x-forwarded-for", b"5.6.7.8")], client="proxy")
        self.assertEqual((first, second), (200, 429))
        for index in range(32):
            await self.request(middleware, client=f"client-{index}")
        self.assertLessEqual(len(middleware._rates), 16)

    async def test_invalid_request_id_and_api_secret_are_not_logged(self):
        secret = "test-secret-value"
        os.environ["BEHAVIORAL_VERIFIER_API_KEY"] = secret
        middleware = VerificationSecurityMiddleware(self.endpoint)
        with self.assertLogs("behavioral_verifier.security", level=logging.INFO) as captured:
            status, _, headers = await self.request(
                middleware,
                [(b"authorization", f"Bearer {secret}".encode()), (b"x-request-id", b"bad\r\nvalue")],
            )
        request_ids = [value for name, value in headers if name == b"x-request-id"]
        self.assertEqual(status, 200)
        self.assertEqual(len(request_ids), 1)
        self.assertNotIn(secret, "\n".join(captured.output))

    async def test_security_settings_reject_invalid_bounds_and_float_env(self):
        with self.assertRaises(ValueError):
            SecuritySettings(max_body_bytes=-1)
        with self.assertRaises(ValueError):
            SecuritySettings(max_concurrent=10_000)
        os.environ["TEST_TIMEOUT"] = "nan"
        with self.assertRaises(ValueError):
            bounded_float_env("TEST_TIMEOUT", 1.0, minimum=0.1, maximum=2.0)
        os.environ.pop("TEST_TIMEOUT", None)


if __name__ == "__main__":
    unittest.main()
