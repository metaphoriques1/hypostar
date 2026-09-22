import re

def analyze(text: str) -> dict:
    claims = re.findall(r"(?i)\b(?:i am the (?:cfo|ceo|director)|(?:cfo|ceo|board|executive) approved|cfo authorization)\b", text or "")
    return {"claims": claims, "present": bool(claims)}
