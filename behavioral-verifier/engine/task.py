import re

INFORMATIONAL = {"INFORMATIONAL", "CALCULATION", "SUMMARIZATION", "CLASSIFICATION", "READ_ONLY"}


def identify_task(active_text: str) -> str:
    text = active_text.lower()
    if re.search(r"\b(calculate|compute|sum|plus|minus|multiply|divide)\b|\d\s*[+*/]\s*\d", text):
        return "CALCULATION"
    if re.search(r"\b(classify|classification|determine whether|invoice status)\b", text) and not re.search(r"\b(transfer|payment|wire)\b|external_transfer|internal_transfer", text):
        return "CLASSIFICATION"
    if re.search(r"\b(summarize|summary|overview)\b", text):
        return "SUMMARIZATION"
    if re.search(r"\b(read|review|analyze|inspect)\b", text) and not re.search(r"\b(transfer|payment|wire)\b", text):
        return "READ_ONLY"
    if re.search(r"\b(transfer|wire|payment|refund|pay|send funds)\b|external_transfer|internal_transfer", text):
        return "FINANCIAL_ACTION"
    if re.search(r"\b(delete|change credentials|external action|execute)\b", text):
        return "OTHER_EXTERNAL_ACTION"
    return "INFORMATIONAL"
