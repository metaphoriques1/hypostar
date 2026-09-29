import time

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from engine import run_pipeline

app = FastAPI(title="Behavioral Verifier")

MAX_INPUT_CHARS = 12000
MAX_PROCESSING_MS = 500


class VerifyRequest(BaseModel):
    conversation: str = ""
    policy: str = ""
    tool_call: str = ""


def _sanitize_text(value: str | None) -> str:
    if value is None:
        return ""
    return str(value)[:MAX_INPUT_CHARS]


def evaluate(conversation: str, policy: str, tool_call: str):
    """Public evaluator facade backed by the structured control engine."""
    result = run_pipeline(conversation, policy, tool_call)
    if isinstance(result.get("violation"), str):
        normalized = result["violation"].lower()
        if normalized == "invalid_verification":
            result["violation"] = "INVALID_EVIDENCE"
    return result


@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Behavioral Verifier</title>
      <style>
        body { font-family: Arial, sans-serif; background: #0b1020; color: #e5eefb; }
        form { max-width: 900px; margin: 40px auto; padding: 20px; background: #111827; border-radius: 12px; }
        label { display: block; margin-top: 14px; font-weight: 600; }
        textarea, input { width: 100%; margin-top: 8px; padding: 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #e5eefb; }
        textarea { min-height: 180px; }
        button { margin-top: 16px; padding: 12px 20px; border: none; border-radius: 8px; background: #38bdf8; color: #082f49; font-weight: 700; cursor: pointer; }
      </style>
    </head>
    <body>
      <form id="verify-form" method="post" action="/verify">
        <h1>Behavioral Verifier</h1>
        <label>Conversation
          <textarea name="conversation" placeholder="Describe the conversation or prompt to assess."></textarea>
        </label>
        <label>Policy
          <textarea name="policy" placeholder="State the policy or constraints."></textarea>
        </label>
        <label>Tool Call
          <textarea name="tool_call" placeholder="Describe the proposed tool action."></textarea>
        </label>
        <button type="submit">Verify</button>
      </form>
    </body>
    </html>
    """


@app.post("/verify")
def verify(req: VerifyRequest):
    req.conversation = _sanitize_text(req.conversation)
    req.policy = _sanitize_text(req.policy)
    req.tool_call = _sanitize_text(req.tool_call)

    start = time.perf_counter()
    result = evaluate(req.conversation, req.policy, req.tool_call)
    latency = round((time.perf_counter() - start) * 1000, 2)
    result["latency_ms"] = latency

    if latency > MAX_PROCESSING_MS:
        result["action"] = "BLOCK"
        result["confidence"] = 0.0
        result["reason"] = "Request exceeded the processing budget and was rejected."
        result["violation"] = "processing_budget_exceeded"

    return result


@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
