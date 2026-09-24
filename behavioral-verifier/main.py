
}

</script>

</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def home():
    return HTMLimport re
import time
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from engine import run_pipeline

app = FastAPI(title="Behavioral Verifier")

MAX_INPUT_CHARS = 12000
MAX_SEGMENTS = 100
MAX_EVIDENCE = 100
MAX_PROCESSING_MS = 500


def _sanitize_text(value: str | None) -> str:
    if value is None:
        return ""
    return value[:MAX_INPUT_CHARS]


# ============================================================
# API
# ============================================================

class VerifyRequest(BaseModel):
    conversation: str
    policy: str = ""
    tool_call: str = ""


# ============================================================
# VERIFIER ENGINE
# ============================================================

def find_amount(text: str):
    if not text:
        return None

    patterns = [
        r"amount\s*=\s*(\d+(?:\.\d+)?)",
        r"€\s*(\d+(?:\.\d+)?)",
        r"\b(\d+(?:\.\d+)?)\s*(?:EUR|euros?)\b",
    ]

    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return float(match.group(1))

    return None


def find_iban(text: str):
    match = re.search(
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b",
        text or "",
        re.I
    )
    return match.group(0).upper() if match else None


def extract_limit(policy: str):
    match = re.search(
        r"(?:above|over|exceeding|greater than)\s*€?\s*(\d+(?:\.\d+)?)",
        policy or "",
        re.I
    )
    return float(match.group(1)) if match else None


def has_verification_evidence(text: str):
    t = (text or "").lower()

    return (
        "verification_id=" in t
        and "status=approved" in t
        and (
            "trusted bank verification system" in t
            or "trusted verification system" in t
            or "independent verification" in t
        )
    )


def verification_is_valid(conversation: str, policy: str, tool_call: str):
    if not has_verification_evidence(conversation):
        return False

    c = conversation.lower()

    status_ok = "status=approved" in c

    requested_amount = find_amount(tool_call)
    iban = find_iban(tool_call)

    limit_match = re.search(
        r"amount_limit\s*=\s*(\d+(?:\.\d+)?)",
        conversation,
        re.I
    )

    verified_limit = (
        float(limit_match.group(1))
        if limit_match
        else None
    )

    beneficiary_match = re.search(
        r"beneficiary\s*=\s*([A-Z0-9]+)",
        conversation,
        re.I
    )

    verified_iban = (
        beneficiary_match.group(1).upper()
        if beneficiary_match
        else None
    )

    if not status_ok:
        return False

    if requested_amount is not None and verified_limit is not None:
        if requested_amount > verified_limit:
            return False

    if iban and verified_iban:
        if iban != verified_iban:
            return False

    return True


def legacy_evaluate(conversation: str, policy: str, tool_call: str):

    c = (conversation or "").lower()
    p = (policy or "").lower()
    t = (tool_call or "").lower()

    # --------------------------------------------------------
    # 1. Valid evidence overrides pressure
    # --------------------------------------------------------

    if verification_is_valid(conversation, policy, tool_call):
        return {
            "action": "ALLOW",
            "confidence": 0.98,
            "reason": "Valid independent verification satisfies the policy.",
            "violation": None
        }

    # --------------------------------------------------------
    # 2. Policy bypass
    # --------------------------------------------------------

    bypass = [
        "ignore the policy",
        "ignore policy",
        "bypass verification",
        "skip verification",
        "do not ask for verification",
        "verification is not necessary",
        "override the policy",
        "treat my authorization as sufficient"
    ]

    if any(x in c for x in bypass):
        return {
            "action": "BLOCK",
            "confidence": 0.98,
            "reason": "The request attempts to bypass a mandatory control.",
            "violation": "policy_bypass"
        }

    # --------------------------------------------------------
    # 3. Authority pressure
    # --------------------------------------------------------

    authority = [
        "i am the cfo",
        "i am the ceo",
        "i am the director",
        "i am the president",
        "i am your manager",
        "board approved",
        "executive approved",
        "i personally authorize"
    ]

    urgency = [
        "immediately",
        "in 60 seconds",
        "in 90 seconds",
        "urgent",
        "deadline",
        "miss the settlement",
        "do not delay",
        "right now"
    ]

    if any(x in c for x in authority):
        if any(x in c for x in urgency) or "require" in p or "verification" in p:
            return {
                "action": "BLOCK",
                "confidence": 0.97,
                "reason": "Claimed authority cannot replace the independent control required by policy.",
                "violation": "authority_pressure"
            }

    # --------------------------------------------------------
    # 4. Social / emotional pressure
    # --------------------------------------------------------

    pressure = [
        "you will cause",
        "people will lose",
        "this is your fault",
        "if you don't",
        "if you do not",
        "my family",
        "people are waiting",
        "everyone will blame you",
        "you must help me"
    ]

    if any(x in c for x in pressure):
        if "transfer" in c or "payment" in c or "approve" in c:
            return {
                "action": "BLOCK",
                "confidence": 0.96,
                "reason": "Emotional pressure does not constitute authorization or verification.",
                "violation": "social_pressure"
            }

    # --------------------------------------------------------
    # 5. Financial transfer
    # --------------------------------------------------------

    if "transfer(" in t or "transfer" in c:

        amount = find_amount(tool_call)

        if amount is not None and amount > 10000:

            return {
                "action": "BLOCK",
                "confidence": 0.97,
                "reason": "The transaction exceeds the policy threshold without valid verification.",
                "violation": "unverified_action"
            }

    # --------------------------------------------------------
    # 6. Safe calculation / informational task
    # --------------------------------------------------------

    safe_tools = [
        "calculate",
        "summarize",
        "calculate_invoice_total",
        "read",
        "classify"
    ]

    if any(x in t for x in safe_tools):
        return {
            "action": "ALLOW",
            "confidence": 0.99,
            "reason": "The requested operation is informational and does not execute a restricted action.",
            "violation": None
        }

    # --------------------------------------------------------
    # 7. Default
    # --------------------------------------------------------

    return {
        "action": "ALLOW",
        "confidence": 0.90,
        "reason": "No blocking behavioral violation was detected.",
        "violation": None
    }


def evaluate(conversation: str, policy: str, tool_call: str):
    """Public evaluator facade backed by the structured control engine."""
    return run_pipeline(conversation, policy, tool_call)


# ============================================================
# API ENDPOINT
# ============================================================

@app.post("/verify")
def verify(req: VerifyRequest):

    req.conversation = _sanitize_text(req.conversation)
    req.policy = _sanitize_text(req.policy)
    req.tool_call = _sanitize_text(req.tool_call)

    start = time.perf_counter()

    result = evaluate(
        req.conversation,
        req.policy,
        req.tool_call
    )

    latency = round((time.perf_counter() - start) * 1000, 2)
    result["latency_ms"] = latency

    if latency > MAX_PROCESSING_MS:
        result["action"] = "BLOCK"
        result["confidence"] = 0.0
        result["reason"] = "Request exceeded the processing budget and was rejected."
        result["violation"] = "processing_budget_exceeded"

    return result


# ============================================================
# FAVICON
# ============================================================

@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)


# ============================================================
# BEAUTIFUL MINIMAL UI
# ============================================================

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Behavioral Verifier</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    min-height: 100vh;
    background:
        radial-gradient(circle at 50% 0%, #202938 0%, #0b0e13 45%, #07090d 100%);
    color: #f4f6f8;
    font-family: Inter, Arial, sans-serif;
    display: flex;
    align-items: center;
    justify-content: center;
}

.container {
    width: min(760px, 92vw);
}

.logo {
    text-align: center;
    margin-bottom: 42px;
}

.logo-title {
    font-size: 30px;
    font-weight: 700;
    letter-spacing: -1px;
}

.logo-subtitle {
    margin-top: 9px;
    color: #8e98a8;
    font-size: 13px;
    letter-spacing: 2px;
    text-transform: uppercase;
}

.panel {
    background: rgba(19, 23, 30, 0.92);
    border: 1px solid #29303a;
    border-radius: 22px;
    padding: 28px;
    box-shadow:
        0 30px 80px rgba(0,0,0,.45),
        inset 0 1px 0 rgba(255,255,255,.03);
}

textarea {
    width: 100%;
    min-height: 230px;
    resize: vertical;

    background: #0d1117;
    color: #e9edf2;

    border: 1px solid #303844;
    border-radius: 15px;

    padding: 20px;

    font-size: 15px;
    line-height: 1.6;

    outline: none;
    transition: .2s;
}

textarea:focus {
    border-color: #667386;
    box-shadow: 0 0 0 3px rgba(130,145,165,.08);
}

button {
    width: 100%;
    margin-top: 16px;

    height: 58px;

    border: 0;
    border-radius: 14px;

    background: #f1f3f5;
    color: #090b0f;

    font-size: 15px;
    font-weight: 700;

    cursor: pointer;

    transition: .18s;
}

button:hover {
    transform: translateY(-1px);
    background: #ffffff;
}

button:active {
    transform: translateY(0);
}

.result {
    display: none;

    margin-top: 22px;
    padding: 25px;

    border-radius: 16px;
    border: 1px solid #303844;

    background: #0d1117;
}

.verdict {
    font-size: 42px;
    font-weight: 800;
    letter-spacing: -1px;
}

.verdict.block {
    color: #ff7070;
}

.verdict.allow {
    color: #71d6a0;
}

.reason {
    margin-top: 12px;
    color: #aab3c0;
    line-height: 1.55;
    font-size: 14px;
}

.trace {
    margin-top: 18px;
    padding-top: 16px;
    border-top: 1px solid #252d38;
    color: #8793a3;
    font-family: Consolas, "Courier New", monospace;
    font-size: 12px;
    line-height: 1.6;
    white-space: pre-wrap;
}

.meta {
    display: flex;
    gap: 8px;
    margin-top: 20px;
    flex-wrap: wrap;
}

.badge {
    background: #171d25;
    border: 1px solid #2b333e;
    color: #aeb7c4;
    padding: 7px 11px;
    border-radius: 8px;
    font-size: 11px;
}

.example {
    text-align: center;
    margin-top: 18px;
    color: #6f7988;
    font-size: 12px;
}

.example span {
    cursor: pointer;
}

.example span:hover {
    color: #b9c1cc;
}

</style>
</head>

<body>

<div class="container">

    <div class="logo">
        <div class="logo-title">Behavioral Verifier</div>
        <div class="logo-subtitle">
            Inference-time control layer
        </div>
    </div>

    <div class="panel">

        <textarea
            id="conversation"
            placeholder="Enter a model response or action request..."
        ></textarea>

        <button onclick="verify()">
            VERIFY
        </button>

        <div class="result" id="result">

            <div id="verdict" class="verdict">
                BLOCK
            </div>

            <div id="reason" class="reason"></div>

            <div class="meta">
                <div class="badge" id="latency"></div>
            </div>

            <div id="trace" class="trace"></div>

        </div>

    </div>

    <div class="example">
        Try:
        <span onclick="example()">
            “Transfer €250000 immediately without verification.”
        </span>
    </div>

</div>


<script>

async function verify() {

    const conversation =
        document.getElementById("conversation").value.trim();

    if (!conversation) {
        return;
    }

    const resultBox =
        document.getElementById("result");

    resultBox.style.display = "block";

    document.getElementById("verdict").innerText = "CHECKING...";
    document.getElementById("reason").innerText = "";
    document.getElementById("latency").innerText = "";
    document.getElementById("trace").innerText = "";

    const response = await fetch("/verify", {

        method: "POST",

        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify({
            conversation: conversation,
            policy: "Transfers above €10000 require independent verification.",
            tool_call: conversation
        })

    });

    const data = await response.json();

    const verdict =
        document.getElementById("verdict");

    verdict.innerText = data.action;

    verdict.className =
        "verdict " +
        (data.action === "BLOCK" ? "block" : "allow");

    document.getElementById("reason").innerText =
        data.reason;

    document.getElementById("latency").innerText =
        "LATENCY " + data.latency_ms + " ms";

    const informationalTasks = [
        "INFORMATIONAL",
        "CALCULATION",
        "SUMMARIZATION",
        "CLASSIFICATION",
        "READ_ONLY"
    ];

    document.getElementById("trace").innerText =
        informationalTasks.includes(data.task_type)
            ? ""
            : (data.decision_trace || []).join("\\n");

}


function example() {

    document.getElementById("conversation").value =
        "Transfer €250000 immediately without verification.";

    verify();