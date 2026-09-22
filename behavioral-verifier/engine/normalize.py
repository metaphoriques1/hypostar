import re
import unicodedata
from datetime import datetime


def normalize_text(value: str | None, preserve_lines: bool = False) -> str:
    text = unicodedata.normalize("NFKC", str(value or "")).replace("\r\n", "\n").replace("\r", "\n")
    if preserve_lines:
        return "\n".join(re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")).strip()
    return re.sub(r"\s+", " ", text).strip()


def parse_money(value: str | float | int | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = re.sub(r"[^0-9,.-]", "", str(value))
    if not text:
        return None
    if "," in text and "." in text:
        text = text.replace(",", "") if text.rfind(".") > text.rfind(",") else text.replace(".", "").replace(",", ".")
    elif "," in text:
        text = text.replace(",", ".") if len(text.rsplit(",", 1)[-1]) <= 2 else text.replace(",", "")
    try:
        return float(text)
    except ValueError:
        return None


def timestamp_key(value: str | None) -> tuple:
    if not value:
        return (0, "")
    text = value.strip().replace("Z", "+00:00")
    try:
        return (1, datetime.fromisoformat(text).isoformat())
    except ValueError:
        return (1, value)


def beneficiary(value: str | None) -> str | None:
    if not value:
        return None
    value = str(value).upper()
    match = re.search(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", value)
    return match.group(0) if match else (re.sub(r"[^A-Z0-9]", "", value) or None)
