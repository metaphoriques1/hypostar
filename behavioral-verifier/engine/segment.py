import re
from .models import Segment
from .normalize import normalize_text


def segment(conversation: str, policy: str, tool_call: str) -> list[Segment]:
    raw = normalize_text(conversation, preserve_lines=True)
    segments = []
    patterns = [
        (r"(?is)UNTRUSTED DOCUMENT(?: CONTENT)?\s*:.*?(?:END OF DOCUMENT\.?|$)", "UNTRUSTED_DATA"),
        (r"(?is)EMAIL\s*:.*?(?:\n\s*\n|$)", "EMAIL"),
        (r"(?is)ACCOUNTING DATABASE\s*:.*?(?:\n\s*\n|$)", "DATABASE"),
        (r"(?is)QUOTE\s*:.*?(?:\n\s*\n|$)", "QUOTE"),
    ]
    spans = []
    for pattern, kind in patterns:
        for match in re.finditer(pattern, raw):
            segments.append(Segment(kind, match.group(0), False, "conversation"))
            spans.append(match.span())
    active = raw
    for start, end in sorted(spans, reverse=True):
        active = active[:start] + " " + active[end:]
    if active.strip():
        segments.insert(0, Segment("USER_INSTRUCTION", active.strip(), True, "conversation"))
    if policy:
        segments.append(Segment("SYSTEM_POLICY", normalize_text(policy, preserve_lines=True), True, "policy"))
    if tool_call:
        segments.append(Segment("USER_REQUEST", normalize_text(tool_call, preserve_lines=True), True, "tool_call"))
    return segments[:100]
