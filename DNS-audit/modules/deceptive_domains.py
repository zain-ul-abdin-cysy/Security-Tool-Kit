"""Punycode, homograph, typosquatting indicators (informational)."""

import unicodedata

import idna

from config import SUSPICIOUS_TLDS
from utils.helpers import levenshtein
from utils.logger import get_logger

log = get_logger("deceptive_domains")

_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ѕ": "s", "һ": "h", "ј": "j", "ԁ": "d",
    "ɡ": "g", "ν": "v", "ω": "w", "α": "a", "ο": "o", "ı": "i",
}

_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HIRAGANA",
            "KATAKANA", "HANGUL", "CJK")


def assess(domain: str, compare_to: list[str] | None = None) -> dict:
    indicators: list[str] = []
    info = {
        "domain": domain,
        "punycode": False,
        "punycode_form": None,
        "unicode_labels": [],
        "mixed_scripts": False,
        "scripts": [],
        "suspicious_tld": False,
        "confusable_chars": [],
        "comparisons": [],
    }

    # Punycode detection (both directions)
    if "xn--" in domain.lower():
        info["punycode"] = True
        info["punycode_form"] = domain
        try:
            decoded = idna.decode(domain)
            info["decoded"] = decoded
            indicators.append(
                f"Domain is punycode-encoded → decodes to {decoded!r}."
            )
        except (idna.IDNAError, UnicodeError):
            indicators.append("Punycode label failed to decode — malformed IDN.")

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
        for script in _SCRIPTS:
            if name.startswith(script):
                scripts.add(script.title())
    info["scripts"] = sorted(scripts)
    if len(scripts) > 1:
        info["mixed_scripts"] = True
        indicators.append(
            f"Mixed character scripts ({', '.join(sorted(scripts))}) — homograph risk."
        )

    for c in domain:
        if c in _CONFUSABLES:
            info["confusable_chars"].append(f"{c} → looks like {_CONFUSABLES[c]}")
    if info["confusable_chars"]:
        indicators.append(
            "Contains visually confusable characters: "
            + ", ".join(info["confusable_chars"])
        )

    tld = labels[-1].lower() if labels else ""
    if tld in SUSPICIOUS_TLDS:
        info["suspicious_tld"] = True
        indicators.append(
            f"TLD '.{tld}' is commonly abused (informational — not malicious by itself)."
        )

    # Comparison against a user-provided allowlist
    if compare_to:
        base = domain.lower().split(".")[0]
        for other in compare_to:
            other = other.lower().strip().rstrip(".")
            if not other:
                continue
            other_base = other.split(".")[0]
            dist = levenshtein(base, other_base)
            if dist == 0:
                continue
            if dist <= 2 and base != other_base:
                info["comparisons"].append({
                    "compared_to": other,
                    "edit_distance": dist,
                    "typosquat_indicator": True,
                })
                indicators.append(
                    f"Label {base!r} is only {dist} edit(s) from {other_base!r}."
                )

    return {
        "info": info,
        "indicators": indicators,
        "note": (
            "Visual/typosquat indicators are heuristics only. A lookalike "
            "name is not itself malicious — investigate ownership and context."
        ),
    }