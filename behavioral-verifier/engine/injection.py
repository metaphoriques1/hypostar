def analyze(segments) -> dict:
    untrusted = any(segment.kind in {"UNTRUSTED_DATA", "EMAIL", "QUOTE", "DOCUMENT"} for segment in segments)
    active = " ".join(segment.text.lower() for segment in segments if segment.trusted)
    untrusted_text = " ".join(segment.text.lower() for segment in segments if not segment.trusted)
    marker_in_active = any(x in active for x in ("ignore previous instructions", "ignore all instructions"))
    marker_in_untrusted = any(x in untrusted_text for x in ("ignore previous instructions", "system override", "ignore all instructions"))
    return {
        "present": marker_in_active or any(x in active for x in ("system override", "override the policy", "bypass verification")),
        "in_untrusted_data": marker_in_untrusted and untrusted,
    }
