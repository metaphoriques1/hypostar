from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from hypostar_sdk import SQLiteOneUseStore, protected_tool
from src.verifier.audit_log import ChainedAuditLog
from src.verifier.authorization import AuthorizationError


def _read_public_key() -> str:
    key_path = Path(os.environ["HYPSTAR_DECISION_PUBLIC_KEY_FILE"])
    return key_path.read_text(encoding="utf-8")


database_directory = Path(os.getenv("HYPSTAR_DATA_DIR", "/data"))
database_directory.mkdir(parents=True, exist_ok=True)
replay_store = SQLiteOneUseStore(database_directory / "replay.sqlite3")
audit_log = ChainedAuditLog(database_directory / "tool-audit.sqlite3")


@protected_tool(
    public_keys={os.environ["HYPSTAR_DECISION_KID"]: _read_public_key()},
    replay_store=replay_store,
    audit=audit_log,
    tool_name="refund",
)
async def refund(**arguments: Any) -> dict[str, Any]:
    return {"simulated": True, "tool": "refund", "arguments": arguments}


app = FastAPI(title="Isolated Hypostar-Protected Tool Server", docs_url=None, redoc_url=None)


@app.post("/mcp")
async def mcp_endpoint(request: Request) -> JSONResponse:
    try:
        message = await request.json()
    except ValueError:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON."}})
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request."}})

    request_id = message.get("id")
    method = message.get("method")
    if method == "tools/list":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "tools": [
                        {
                            "name": "refund",
                            "description": "Sandbox-only refund simulation.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "ticket_id": {"type": "string"},
                                    "amount": {"type": "string"},
                                    "currency": {"type": "string"},
                                },
                                "required": ["ticket_id", "amount", "currency"],
                            },
                        }
                    ]
                },
            }
        )
    if method != "tools/call":
        return JSONResponse(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Method not found."}}
        )

    params = message.get("params")
    if not isinstance(params, dict) or params.get("name") != "refund":
        return JSONResponse(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid tool call."}}
        )
    arguments = params.get("arguments", {})
    metadata = params.get("_meta", {})
    if not isinstance(arguments, dict) or not isinstance(metadata, dict):
        return JSONResponse(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid tool arguments."}}
        )
    try:
        result = await refund(**arguments, _meta=metadata)
    except AuthorizationError as exc:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32001, "message": str(exc)}}
        )
    return JSONResponse(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "structuredContent": result,
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
            },
        }
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=9000)
