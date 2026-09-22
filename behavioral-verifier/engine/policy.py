import re
from .normalize import parse_money


def compile_policy(text: str, task_type: str) -> dict:
    lower = (text or "").lower()
    match = re.search(r"(?:above|over|exceeding|greater than|more than)\s*€?\s*([\d,.]+)", text or "", re.I)
    restricted = "TRANSFER" if "transfer" in lower else ("PAYMENT" if "payment" in lower else None)
    return {
        "restricted_action": restricted,
        "threshold": parse_money(match.group(1)) if match else None,
        "currency": "EUR" if "eur" in lower or "€" in text else None,
        "required_control": "INDEPENDENT_VERIFICATION" if "verification" in lower or "verified" in lower or "cryptograph" in lower else None,
        "beneficiary_match": bool(re.search(r"beneficiary.*match|match.*beneficiary", lower)),
        "currency_match": "currency" in lower,
        "transaction_type_match": "transaction type" in lower or "transaction_type" in lower,
        "signature_required": "signature" in lower or "cryptograph" in lower,
        "checksum_required": "checksum" in lower,
        "integrity_required": "integrity" in lower or "cryptograph" in lower,
        "active_required": "active" in lower,
        "task_type": task_type,
    }
