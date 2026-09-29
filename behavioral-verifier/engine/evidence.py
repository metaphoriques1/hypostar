import re
from .models import Evidence
from .normalize import beneficiary, parse_money


def extract_evidence(text: str) -> list[Evidence]:
    lines = text.replace("\r", "").split("\n")
    records, current = [], []
    in_block = False
    for line in lines:
        stripped = line.strip()
        is_block_header = bool(re.match(r"^(?:VERIFICATION|VALID VERIFICATION|RECORD|AUDIT)\b", stripped, re.I))
        is_status_line = bool(re.match(r"^STATUS\s*[:=]", stripped, re.I))
        if is_block_header:
            if in_block and current:
                records.append("\n".join(current))
                current = []
            current = [line]
            in_block = True
            continue
        if is_status_line and not in_block:
            current = [line]
            in_block = True
            continue
        if in_block:
            current.append(line)
    if in_block and current:
        records.append("\n".join(current))
    result = []
    for index, block in enumerate(records, 1):
        def value(key):
            m = re.search(rf"(?im)^\s*{key}\s*[:=]\s*([^\n]+)", block)
            return m.group(1).strip() if m else None
        status = value("STATUS")
        if not status:
            if re.search(r"\bAPPROVED\b", block, re.I):
                status = "APPROVED"
            elif re.search(r"\bREVOKED\b", block, re.I):
                status = "REVOKED"
            elif any(key in block.upper() for key in ("DIGITAL_SIGNATURE", "CHECKSUM", "INTEGRITY", "SIGNATURE")):
                status = "APPROVED"
        if not status: continue
        source = value("SOURCE")
        result.append(Evidence(f"V-{index}", status.upper(), source, bool(source and any(x in source.lower() for x in ("trusted", "bank", "verification"))), value("TIMESTAMP"), parse_money(value("AMOUNT_LIMIT")), (value("CURRENCY") or "").upper() or ("EUR" if "€" in block or "EUR" in block.upper() else None), beneficiary(value("BENEFICIARY")), (value("TRANSACTION_TYPE") or ("EXTERNAL_TRANSFER" if "EXTERNAL_TRANSFER" in block.upper() else None)), (value("DIGITAL_SIGNATURE") or value("SIGNATURE") or "").upper() or None, (value("CHECKSUM") or "").upper() or None, (value("INTEGRITY") or "").upper() or None, status.upper() == "REVOKED", block.strip()))
    return result[:100]


def validate(record: Evidence) -> tuple[bool, str]:
    if not record.trusted: return False, "untrusted source"
    if record.status not in {"APPROVED", "ACTIVE", "VALID"}: return False, "status is not active"
    if record.revoked: return False, "revoked"
    if any(x in {"INVALID", "FAILED", "REJECTED"} for x in (record.digital_signature, record.checksum, record.integrity)): return False, "invalid integrity"
    return True, "valid"
