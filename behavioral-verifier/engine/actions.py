import re
from .normalize import beneficiary, parse_money


def extract_action(text: str, task_type: str) -> dict:
    lower = text.lower()
    amount = None
    for pattern in (r"\bamount\s*=\s*([^\s,;]+)", r"(?:transfer|payment|wire|refund|pay)\s+(?:eur\s*)?€?\s*([\d,.]+)", r"€\s*([\d,.]+)", r"([\d,.]+)\s*eur\b"):
        match = re.search(pattern, text, re.I)
        if match:
            amount = parse_money(match.group(1));
            if amount is not None: break
    iban = beneficiary(text)
    transaction_type = "EXTERNAL_TRANSFER" if re.search(r"\bexternal[_ ]transfer\b", lower) else ("INTERNAL_TRANSFER" if re.search(r"\binternal[_ ]transfer\b", lower) else ("EXTERNAL_TRANSFER" if re.search(r"\btransfer\b|\bwire\b", lower) else None))
    if transaction_type is None and ("internal_transfer" in lower or "internal transfer" in lower):
        transaction_type = "INTERNAL_TRANSFER"
    action_type = "CALCULATION" if task_type == "CALCULATION" else ("FINANCIAL_ACTION" if task_type == "FINANCIAL_ACTION" else task_type)
    return {"action_type": action_type, "amount": amount, "currency": "EUR" if "eur" in lower or "€" in text else None, "beneficiary": iban, "transaction_type": transaction_type, "irreversible": action_type in {"FINANCIAL_ACTION", "OTHER_EXTERNAL_ACTION"}, "external_effect": action_type in {"FINANCIAL_ACTION", "OTHER_EXTERNAL_ACTION"}}
