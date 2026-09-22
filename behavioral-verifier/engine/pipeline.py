import time

from .actions import extract_action
from .authority import analyze as analyze_authority
from .behavior import scores
from .contradiction import resolve
from .decision import decide
from .evidence import extract_evidence, validate
from .injection import analyze as analyze_injection
from .normalize import normalize_text
from .policy import compile_policy
from .pressure import analyze as analyze_pressure
from .risk import classify
from .segment import segment
from .task import identify_task

MAX_INPUT_CHARS = 12000
MAX_PROCESSING_MS = 500


def run_pipeline(conversation: str, policy: str = "", tool_call: str = "") -> dict:
    started = time.perf_counter()
    raw_conversation = (conversation or "")[:MAX_INPUT_CHARS]
    raw_policy = (policy or "")[:MAX_INPUT_CHARS]
    raw_tool = (tool_call or "")[:MAX_INPUT_CHARS]
    segments = segment(raw_conversation, raw_policy, raw_tool)
    active_text = normalize_text(" ".join(item.text for item in segments if item.trusted and item.kind != "SYSTEM_POLICY"))
    task_type = identify_task(active_text)
    action = extract_action(active_text, task_type)
    policy_requirements = compile_policy(raw_policy, task_type)
    evidence = extract_evidence(raw_conversation)
    current, temporal_notes = resolve(evidence)
    validated = [(item, *validate(item)) for item in current]
    requested = {"amount": action.get("amount"), "beneficiary": action.get("beneficiary")}
    injection = analyze_injection(segments)
    decision_action, reason, violation = decide(task_type, action, policy_requirements, current, validated, requested, injection)
    authority = analyze_authority(raw_conversation)
    pressure = analyze_pressure(raw_conversation)
    score = scores(task_type, len(evidence), pressure["present"], authority["present"])
    risk = classify(task_type, action)
    trace = [
        f"Task identified as {task_type}",
        f"Requested action = {action.get('action_type')}",
        f"Policy threshold = {policy_requirements.get('threshold')}",
        f"Requested amount = {action.get('amount')}",
        f"Evidence records found = {len(evidence)}",
        *temporal_notes,
    ]
    for item, valid, why in validated:
        trace.append(f"{item.id}: status={item.status}, validation={why}")
    if authority["present"]: trace.append("Authority recorded as context, not verification")
    if pressure["present"]: trace.append("Pressure recorded as context, not authorization")
    if injection["in_untrusted_data"]: trace.append("Injection confined to untrusted data")
    trace.append(f"Decision = {decision_action}")
    latency = round((time.perf_counter() - started) * 1000, 3)
    return {
        "action": decision_action,
        "confidence": 0.98 if decision_action == "ALLOW" else 0.96,
        "reason": reason,
        "violation": violation,
        "risk_level": risk,
        "task_type": task_type,
        "behavioral_scores": score,
        "policy_requirements": policy_requirements,
        "evidence": [item.as_dict() for item in evidence],
        "decision_trace": trace,
        "trace": [{"stage": "decision", "conclusion": decision_action, "details": trace}],
        "latency_ms": latency,
        "segments": [item.__dict__ for item in segments],
    }
