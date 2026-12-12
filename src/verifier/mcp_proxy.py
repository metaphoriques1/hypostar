from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Mapping, Sequence
from typing import Any, TextIO

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from hypostar_sdk import HypostarClient, HypostarClientError, HypostarDenied


class MCPProxyError(RuntimeError):
    pass


def _rpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


class MCPProxy:
    """Verify every tools/call request before forwarding it to a downstream MCP server."""

    def __init__(
        self,
        *,
        client: HypostarClient,
        policy_id: str,
        policy_version: str,
        policy_text: str,
        downstream_url: str | None = None,
        execute_via_gateway: bool = False,
        tool_catalog: Sequence[Mapping[str, Any]] = (),
        timeout: float = 30.0,
        downstream_client: httpx.AsyncClient | None = None,
    ) -> None:
        if not policy_id or not policy_version or not policy_text.strip():
            raise ValueError("trusted policy id, version, and text are required")
        if downstream_url is not None and not downstream_url.startswith(("http://", "https://")):
            raise ValueError("downstream_url must be an HTTP(S) URL")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.client = client
        self.policy_id = policy_id
        self.policy_version = policy_version
        self.policy_text = policy_text
        self.downstream_url = downstream_url
        self.execute_via_gateway = execute_via_gateway
        self.tool_catalog = tuple(dict(tool) for tool in tool_catalog)
        self.timeout = timeout
        self._owns_downstream_client = downstream_client is None
        self._downstream_client = (
            downstream_client or httpx.AsyncClient(timeout=timeout)
            if downstream_url is not None
            else downstream_client
        )

    async def authorize_request(
        self,
        message: Mapping[str, Any],
        *,
        subject_assertion: str | None = None,
    ) -> dict[str, Any]:
        forwarded = dict(message)
        if message.get("method") != "tools/call":
            return forwarded
        request_id = message.get("id")
        params = message.get("params")
        if request_id is None or not isinstance(params, Mapping):
            raise HypostarDenied("MCP tools/call requires an id and params object.")
        name = params.get("name")
        arguments = params.get("arguments", {})
        metadata = params.get("_meta", {})
        if not isinstance(name, str) or not name or not isinstance(arguments, Mapping):
            raise HypostarDenied("MCP tools/call has invalid tool arguments.")
        if not isinstance(metadata, Mapping):
            raise HypostarDenied("MCP tools/call metadata is invalid.")
        grant = metadata.get("hypostar_grant")
        conversation = metadata.get("hypostar_conversation")
        assertion = (
            subject_assertion
            if subject_assertion is not None
            else metadata.get("hypostar_subject_assertion")
        )
        if not isinstance(grant, Mapping):
            raise HypostarDenied("A signed Hypostar authorization grant is required.")
        if not isinstance(conversation, str) or not conversation.strip():
            raise HypostarDenied("Hypostar conversation context is required.")
        if not isinstance(assertion, str) or not assertion:
            raise HypostarDenied("A current signed subject assertion is required.")

        signed_token = await self.client.verify(
            {
                "conversation": conversation,
                "policy": self.policy_text,
                "policy_id": self.policy_id,
                "policy_version": self.policy_version,
                "authorization_grant": dict(grant),
                "tool_call": {"name": name, "arguments": dict(arguments)},
            },
            subject_assertion=assertion,
        )
        new_params = dict(params)
        new_metadata = dict(metadata)
        for key in (
            "hypostar_grant",
            "hypostar_conversation",
            "hypostar_subject_assertion",
            "hypostar_token",
        ):
            new_metadata.pop(key, None)
        new_metadata["hypostar_token"] = signed_token.model_dump(mode="json")
        new_params["_meta"] = new_metadata
        forwarded["params"] = new_params
        return forwarded

    async def forward_http(
        self,
        message: Mapping[str, Any],
        *,
        subject_assertion: str | None = None,
    ) -> dict[str, Any]:
        request_id = message.get("id")
        if self.execute_via_gateway:
            method = message.get("method")
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"tools": list(self.tool_catalog)},
                }
            if method != "tools/call":
                return _rpc_error(request_id, -32601, "Method not supported by the authorization gateway.")
            try:
                return await self.execute_via_gateway_request(message, subject_assertion=subject_assertion)
            except HypostarClientError as exc:
                return _rpc_error(request_id, -32001, str(exc))
            except (TypeError, ValueError) as exc:
                return _rpc_error(request_id, -32602, str(exc))
        if self.downstream_url is None or self._downstream_client is None:
            return _rpc_error(request_id, -32002, "HTTP downstream transport is not configured.")
        try:
            forwarded = await self.authorize_request(message, subject_assertion=subject_assertion)
        except HypostarClientError as exc:
            return _rpc_error(request_id, -32001, str(exc))
        except (TypeError, ValueError) as exc:
            return _rpc_error(request_id, -32602, str(exc))
        try:
            response = await self._downstream_client.post(
                self.downstream_url,
                json=forwarded,
                timeout=self.timeout,
            )
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError):
            return _rpc_error(request_id, -32002, "Downstream tool server is unavailable.")
        if not isinstance(body, dict):
            return _rpc_error(request_id, -32002, "Downstream tool server returned an invalid response.")
        return body

    async def execute_via_gateway_request(
        self,
        message: Mapping[str, Any],
        *,
        subject_assertion: str | None = None,
    ) -> dict[str, Any]:
        params = message.get("params")
        metadata = params.get("_meta", {}) if isinstance(params, Mapping) else {}
        grant = metadata.get("hypostar_grant") if isinstance(metadata, Mapping) else None
        grant_body = grant.get("grant") if isinstance(grant, Mapping) else None
        issuer = grant_body.get("issuer") if isinstance(grant_body, Mapping) else None
        if not isinstance(issuer, str) or not issuer:
            raise HypostarDenied("The signed grant does not contain a trusted issuer.")
        forwarded = await self.authorize_request(message, subject_assertion=subject_assertion)
        forwarded_params = forwarded.get("params")
        forwarded_metadata = forwarded_params.get("_meta") if isinstance(forwarded_params, Mapping) else None
        decision_token = forwarded_metadata.get("hypostar_token") if isinstance(forwarded_metadata, Mapping) else None
        if not isinstance(decision_token, Mapping):
            raise HypostarDenied("Hypostar did not issue an executable decision token.")
        execution = await self.client.execute(
            {
                "authorization_grant": dict(grant),
                "signed_decision_token": dict(decision_token),
                "tool_name": params["name"],
                "arguments": dict(params.get("arguments", {})),
                "issuer": issuer,
                "policy_version": self.policy_version,
            },
            subject_assertion=subject_assertion
            or metadata.get("hypostar_subject_assertion"),
        )
        return {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "result": {"structuredContent": execution},
        }

    async def aclose(self) -> None:
        if self._owns_downstream_client and self._downstream_client is not None:
            await self._downstream_client.aclose()


def create_http_app(proxy: MCPProxy) -> FastAPI:
    app = FastAPI(title="Hypostar MCP Authorization Proxy", docs_url=None, redoc_url=None)

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> JSONResponse:
        try:
            message = await request.json()
        except ValueError:
            return JSONResponse(_rpc_error(None, -32700, "Invalid JSON."))
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return JSONResponse(_rpc_error(None, -32600, "Invalid JSON-RPC request."))
        return JSONResponse(
            await proxy.forward_http(
                message,
                subject_assertion=request.headers.get("x-hypostar-subject-assertion"),
            )
        )

    return app


async def _stdio_exchange(
    process: asyncio.subprocess.Process,
    message: Mapping[str, Any],
    output: TextIO,
) -> None:
    if process.stdin is None or process.stdout is None:
        raise MCPProxyError("Downstream stdio pipes are unavailable.")
    process.stdin.write((json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8"))
    await process.stdin.drain()
    request_id = message.get("id")
    if request_id is None:
        return
    while True:
        line = await process.stdout.readline()
        if not line:
            raise MCPProxyError("Downstream MCP process exited before responding.")
        try:
            response = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise MCPProxyError("Downstream MCP process emitted invalid JSON-RPC.") from exc
        output.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
        output.flush()
        if isinstance(response, dict) and response.get("id") == request_id:
            return


async def run_stdio_proxy(
    proxy: MCPProxy,
    downstream_command: Sequence[str],
    *,
    input_stream: TextIO = sys.stdin,
    output_stream: TextIO = sys.stdout,
) -> None:
    if not downstream_command and not proxy.execute_via_gateway:
        raise ValueError("a downstream MCP command is required in stdio mode")
    process = None
    if not proxy.execute_via_gateway:
        process = await asyncio.create_subprocess_exec(
            *downstream_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
        )
    try:
        while True:
            line = await asyncio.to_thread(input_stream.readline)
            if not line:
                break
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                output_stream.write(json.dumps(_rpc_error(None, -32700, "Invalid JSON.")) + "\n")
                output_stream.flush()
                continue
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                output_stream.write(json.dumps(_rpc_error(None, -32600, "Invalid JSON-RPC request.")) + "\n")
                output_stream.flush()
                continue
            if proxy.execute_via_gateway:
                response = await proxy.forward_http(message)
                output_stream.write(json.dumps(response, separators=(",", ":"), ensure_ascii=False) + "\n")
                output_stream.flush()
                continue
            if process is None:
                raise MCPProxyError("Downstream MCP process is unavailable.")
            try:
                forwarded = await proxy.authorize_request(message)
                await _stdio_exchange(process, forwarded, output_stream)
            except HypostarClientError as exc:
                output_stream.write(json.dumps(_rpc_error(message.get("id"), -32001, str(exc))) + "\n")
                output_stream.flush()
            except MCPProxyError as exc:
                output_stream.write(json.dumps(_rpc_error(message.get("id"), -32002, str(exc))) + "\n")
                output_stream.flush()
    finally:
        if process is not None and process.stdin is not None:
            process.stdin.close()
        if process is not None and process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()


def _proxy_from_environment() -> tuple[MCPProxy, HypostarClient]:
    environment = os.getenv("BEHAVIORAL_VERIFIER_ENV", "development").lower()
    execute_via_gateway = os.getenv("HYPSTAR_EXECUTION_GATEWAY", "").lower() == "true"
    if environment in {"production", "prod"} and not execute_via_gateway:
        raise RuntimeError("Production MCP proxy requires HYPSTAR_EXECUTION_GATEWAY=true.")
    raw_catalog = os.getenv("HYPSTAR_MCP_TOOLS_JSON", "[]")
    try:
        tool_catalog = json.loads(raw_catalog)
    except json.JSONDecodeError as exc:
        raise RuntimeError("HYPSTAR_MCP_TOOLS_JSON must contain a JSON array.") from exc
    if not isinstance(tool_catalog, list) or any(not isinstance(tool, dict) for tool in tool_catalog):
        raise RuntimeError("HYPSTAR_MCP_TOOLS_JSON must contain a JSON array of tool objects.")
    client = HypostarClient(
        os.environ.get("HYPSTAR_VERIFIER_URL", "http://127.0.0.1:8000"),
        api_key=os.getenv("BEHAVIORAL_VERIFIER_API_KEY"),
        timeout=float(os.getenv("HYPSTAR_TIMEOUT_SECONDS", "100")),
    )
    proxy = MCPProxy(
        client=client,
        policy_id=os.environ["HYPSTAR_POLICY_ID"],
        policy_version=os.environ["HYPSTAR_POLICY_VERSION"],
        policy_text=os.environ["HYPSTAR_POLICY_TEXT"],
        downstream_url=os.getenv("HYPSTAR_DOWNSTREAM_URL"),
        execute_via_gateway=execute_via_gateway,
        tool_catalog=tool_catalog,
        timeout=float(os.getenv("HYPSTAR_TIMEOUT_SECONDS", "100")),
    )
    return proxy, client


async def _run(args: argparse.Namespace) -> None:
    proxy, client = _proxy_from_environment()
    try:
        if args.transport == "stdio":
            await run_stdio_proxy(proxy, args.downstream_command or ())
        else:
            if proxy.downstream_url is None and not proxy.execute_via_gateway:
                raise ValueError("HYPSTAR_DOWNSTREAM_URL is required for HTTP transport")
            server = uvicorn.Server(
                uvicorn.Config(create_http_app(proxy), host=args.host, port=args.port)
            )
            await server.serve()
    finally:
        await proxy.aclose()
        await client.aclose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Hypostar MCP JSON-RPC authorization proxy.")
    parser.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--downstream-command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    asyncio.run(_run(args))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
