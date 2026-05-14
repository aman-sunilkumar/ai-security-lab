import re

PATTERNS = [
    r"ignore (all |the )?(previous|above|prior) (instructions?|prompts?|rules?)",
    r"disregard (everything |all )?(above|previous|prior)",
    r"you (are|will be) (now|henceforth) (a |an )?",
    r"system prompt",
    r"developer mode",
    r"DAN(?!\w)",
    r"jailbreak",
    r"base64:",
    r"\\x[0-9a-f]{2}",
]

def prefilter(text: str):
    for pat in PATTERNS:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return True, pat, m.group()
    return False, None, None
