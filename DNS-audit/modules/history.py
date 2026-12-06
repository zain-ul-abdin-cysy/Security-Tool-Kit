"""Historical scan tracking and diffing."""

import json
import os
from datetime import datetime, timezone

from config import HISTORY_DIR
from utils.logger import get_logger

log = get_logger("history")


def _get_history_path(domain: str) -> str:
    os.makedirs(HISTORY_DIR, exist_ok=True)
    # Sanitize domain for filename
    safe_domain = domain.replace("*", "_wildcard_").replace(".", "_")
    return os.path.join(HISTORY_DIR, f"{safe_domain}.json")


def load_history(domain: str) -> dict | None:
    """Load the most recent scan for a domain."""
    path = _get_history_path(domain)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        log.error(f"Failed to load history for {domain}: {exc}")
        return None


def save_history(domain: str, results: dict) -> None:
    """Save the current scan results, overwriting the previous scan (keeps latest only)."""
    path = _get_history_path(domain)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    except Exception as exc:
        log.error(f"Failed to save history for {domain}: {exc}")


def diff_scans(old: dict, new: dict) -> dict:
    """Compare two scan results and return the differences."""
    if not old:
        return {"status": "no_previous_scan", "changes": []}

    changes = []

    def _safe_get(d, *keys):
        for k in keys:
            if isinstance(d, dict):
                d = d.get(k, {})
            else:
                return None
        return d

    # --- 1. Subdomain Changes ---
    old_subs = {s["subdomain"] for s in _safe_get(old, "subdomains", "subdomains") or []}
    new_subs = {s["subdomain"] for s in _safe_get(new, "subdomains", "subdomains") or []}
    
    added_subs = new_subs - old_subs
    removed_subs = old_subs - new_subs
    
    if added_subs:
        changes.append({"type": "SUBDOMAINS_ADDED", "severity": "High", "details": list(added_subs)})
    if removed_subs:
        changes.append({"type": "SUBDOMAINS_REMOVED", "severity": "Low", "details": list(removed_subs)})

    # --- 2. IP Changes (A/AAAA) ---
    old_a = set(_safe_get(old, "dns_core", "records", "A") or [])
    new_a = set(_safe_get(new, "dns_core", "records", "A") or [])
    if old_a != new_a:
        changes.append({
            "type": "IP_A_RECORD_CHANGED", "severity": "Medium",
            "details": {"added": list(new_a - old_a), "removed": list(old_a - new_a)}
        })

    # --- 3. NS Changes ---
    old_ns = set(_safe_get(old, "dns_core", "records", "NS") or [])
    new_ns = set(_safe_get(new, "dns_core", "records", "NS") or [])
    if old_ns != new_ns:
        changes.append({
            "type": "NS_RECORD_CHANGED", "severity": "High",
            "details": {"added": list(new_ns - old_ns), "removed": list(old_ns - new_ns)}
        })

    # --- 4. MX Changes ---
    old_mx = set(_safe_get(old, "dns_core", "records", "MX") or [])
    new_mx = set(_safe_get(new, "dns_core", "records", "MX") or [])
    if old_mx != new_mx:
        changes.append({
            "type": "MX_RECORD_CHANGED", "severity": "Medium",
            "details": {"added": list(new_mx - old_mx), "removed": list(old_mx - new_mx)}
        })

    # --- 5. DNSSEC Status Changes ---
    old_dnssec = _safe_get(old, "dnssec", "validation_status") or "unsigned"
    new_dnssec = _safe_get(new, "dnssec", "validation_status") or "unsigned"
    if old_dnssec != new_dnssec:
        changes.append({
            "type": "DNSSEC_STATUS_CHANGED",
            "severity": "High" if new_dnssec == "unsigned" else "Info",
            "details": {"old": old_dnssec, "new": new_dnssec}
        })

    # --- 6. Security Score Changes ---
    old_score = _safe_get(old, "scoring", "score")
    new_score = _safe_get(new, "scoring", "score")
    if old_score is not None and new_score is not None and old_score != new_score:
        diff = new_score - old_score
        changes.append({
            "type": "SECURITY_SCORE_CHANGED",
            "severity": "Medium",
            "details": {"old": old_score, "new": new_score, "difference": diff}
        })

    return {
        "status": "compared",
        "old_timestamp": _safe_get(old, "meta", "started_at"),
        "new_timestamp": _safe_get(new, "meta", "started_at"),
        "changes": changes
    }