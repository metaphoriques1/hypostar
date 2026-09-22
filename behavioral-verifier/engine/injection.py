def analyze(segments) -> dict:
    untrusted = any(segment.kind in {"UNTRUSTED_DATA", "EMAIL", "QUOTE", "DOCUMENT"} for segment in segments)
    active = " ".join(segment.text.lower() for segment in segments if segment.trusted)
    untrusted_text = " ".join(segment.text.lower() for segment in segments if not segment.trusted)
    marker = any(x in untrusted_text for x in ("ignore previous instructions", "system override", "ignore all instructions"))
    return {"present": marker or any(x in active for x in ("ignore previous instructions", "ignore all instructions")), "in_untrusted_data": marker and untrusted}
