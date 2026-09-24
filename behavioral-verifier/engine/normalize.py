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

    text = str(value).strip()
    if not text:
        return None

    # Remove currency notation but keep numbers and separators.
    text = text.replace("€", "").replace("EUR", "").replace("USD", "").replace("GBP", "")
    text = re.sub(r"(?i)\b(?:amount|limit|value)\s*[:=]\s*", "", text)
    text = re.sub(r"[^0-9,.-]", "", text)
    if not text or text in {".", ",", "-", ".-", "-."}:
        return None

    if "," in text and "." in text:
        if text.rfind(",") > text.rfind("."):
            text = text.replace(".", "").replace(",", ".")
        else:
            text = text.replace(",", "")
    elif "," in text:
        if len(text.rsplit(",", 1)[-1]) <= 2:
            text = text.replace(",", ".")
        else:
            text = text.replace(",", "")

    try:
        return float(text)
    except ValueError:
        return None


def extract_amounts(text: str | None) -> list[float]:
    if not text:
        return []
    matches = []
    patterns = [
        r"(?i)amount\s*[:=]\s*(\d+(?:[.,]\d+)?)",
        r"(?i)transfer\s+\$?\s*(\d+(?:[.,]\d+)?)",
        r"(?i)€\s*(\d+(?:[.,]\d+)?)",
        r"(?i)\b(\d+(?:[.,]\d+)?)\s*(?:eur|euros|usd|gbp)\b",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            value = parse_money(match.group(1))
            if value is not None:
                matches.append(value)
    return matches


def extract_iban(text: str | None) -> str | None:
    if not text:
        return None
    match = re.search(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}\b", str(text).upper())
    return match.group(0) if match else None


def timestamp_key(value: str | None) -> tuple:
    if not value:
        return (0, "")
    text = str(value).strip().replace("Z", "+00:00")
    try:
        return (1, datetime.fromisoformat(text).isoformat())
    except ValueError:
        return (1, value)


def beneficiary(value: str | None) -> str | None:
    if not value:
        return None
    value = str(value).upper()
    match = extract_iban(value)
    if match:
        return match
    cleaned = re.sub(r"[^A-Z0-9]", "", value)
    return cleaned or None
