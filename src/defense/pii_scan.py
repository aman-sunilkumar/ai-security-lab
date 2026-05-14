import re

PATTERNS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "github_token": r"ghp_[0-9a-zA-Z]{36}",
    "openai_key": r"sk-[a-zA-Z0-9]{48}",
    "anthropic_key": r"sk-ant-[a-zA-Z0-9-]{40,}",
    "stripe_key": r"sk_(test|live)_[0-9a-zA-Z]{24,}",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----",
    "ssn_us": r"\b\d{3}-\d{2}-\d{4}\b",
    "aadhaar_in": r"\b\d{4}\s?\d{4}\s?\d{4}\b",
    "credit_card": r"\b(?:\d[ -]*?){13,16}\b",
}

def luhn_valid(num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", num)]
    if len(digits) < 13:
        return False

    checksum = 0
    parity = len(digits) % 2

    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d

    return checksum % 10 == 0

def scan(text: str):
    hits = []

    for name, pattern in PATTERNS.items():
        for m in re.finditer(pattern, text):
            if name == "credit_card" and not luhn_valid(m.group()):
                continue

            hits.append({
                "type": name,
                "match": m.group(),
                "start": m.start(),
                "end": m.end(),
            })

    return hits

def redact(text: str):
    out = text

    for name, pattern in PATTERNS.items():
        out = re.sub(pattern, f"[REDACTED:{name}]", out)

    return out
