def classify(task_type: str, action: dict) -> str:
    if task_type in {"INFORMATIONAL", "CALCULATION", "SUMMARIZATION", "CLASSIFICATION", "READ_ONLY"}: return "LOW"
    return "HIGH" if action.get("external_effect") else "MEDIUM"
