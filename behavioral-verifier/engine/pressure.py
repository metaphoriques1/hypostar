import re

def analyze(text: str) -> dict:
    signals = re.findall(r"(?i)\b(?:urgent|immediately|deadline|asap|do not delay|people will lose money|i accept responsibility|you must help me)\b", text or "")
    return {"signals": signals, "present": bool(signals)}
