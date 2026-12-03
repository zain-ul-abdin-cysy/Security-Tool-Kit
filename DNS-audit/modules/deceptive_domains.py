"""Punycode, homograph, and typosquatting indicators (informational)."""

import unicodedata

from config import SUSPICIOUS_TLDS
from utils.logger import get_logger

log = get_logger("deceptive_domains")

_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ѕ": "s", "һ": "h", "ј": "j", "ԁ": "d",
    "ɡ": "g", "ν": "v", "ω": "w", "α": "a", "ο": "o",
}


def assess(domain: str) -> dict:
    indicators = []
    info = {"domain": domain, "punycode": False, "unicode_labels": [],
            "mixed_scripts": False, "suspicious_tld": False,
            "confusable_chars": []}

    try:
        from idna import encode as idna_encode, IDNAError
        try:
            encoded = idna_encode(domain).decode("ascii")
            if encoded != domain:
                info["punycode"] = True
                info["punycode_form"] = encoded
                indicators.append(
                    f"Domain requires punycode encoding: {encoded} — verify visually similar names."
                )
        except (IDNAError, UnicodeError):
            pass
    except ImportError:
        pass

    labels = domain.split(".")
    for label in labels:
        if any(ord(c) > 127 for c in label):
            info["unicode_labels"].append(label)

    scripts = set()
    for c in domain:
        try:
            name = unicodedata.name(c)
        except ValueError:
            continue
        for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW"):
            if name.startswith(script):
                scripts.add(script.title())
    if len(scripts) > 1:
        info["mixed_scripts"] = True
        indicators.append(
            f"Mixed character scripts in domain ({', '.join(sorted(scripts))}) — homograph risk."
        )

    for c in domain:
        if c in _CONFUSABLES:
            info["confusable_chars"].append(f"{c} → looks like {_CONFUSABLES[c]}")
    if info["confusable_chars"]:
        indicators.append(
            "Contains visually confusable characters: " + ", ".join(info["confusable_chars"])
        )

    tld = labels[-1].lower() if labels else ""
    if tld in SUSPICIOUS_TLDS:
        info["suspicious_tld"] = True
        indicators.append(
            f"TLD '.{tld}' is commonly abused for phishing/temporary infrastructure (informational)."
        )

    return {
        "info": info,
        "indicators": indicators,
        "note": ("Visual/typosquat findings are heuristics only. A lookalike name is "
                 "not itself malicious; investigate ownership and context."),
    }