"""Redirect chain, HTTP→HTTPS enforcement, host-header, open-redirect indicators."""

from urllib.parse import urlparse, urljoin
import requests

from config import MAX_REDIRECTS
from modules.web_security import safe_get
from utils.logger import get_logger

log = get_logger("redirect_checks")


def _follow_chain(start_url: str, max_hops: int = MAX_REDIRECTS) -> dict:
    chain, visited = [], set()
    url = start_url
    for _ in range(max_hops):
        if url in visited:
            return {"chain": chain, "loop": True, "final": url}
        visited.add(url)
        try:
            resp = safe_get(url, allow_redirects=False)
        except Exception as exc:  # noqa: BLE001
            return {"chain": chain, "error": str(exc), "final": url}
        entry = {"url": url, "status": resp.status_code,
                 "location": resp.headers.get("Location")}
        chain.append(entry)
        if resp.status_code in (301, 302, 303, 307, 308) and entry["location"]:
            url = urljoin(url, entry["location"])
            continue
        return {"chain": chain, "loop": False, "final": url}
    return {"chain": chain, "error": "max redirects reached", "final": url}


def assess(domain: str) -> dict:
    http_url = f"http://{domain}"
    https_url = f"https://{domain}"
    out = {"http_chain": None, "https_chain": None, "https_enforced": False,
           "chain_issues": [], "host_header_notes": []}

    http_chain = _follow_chain(http_url)
    out["http_chain"] = http_chain
    https_chain = _follow_chain(https_url)
    out["https_chain"] = https_chain

    # Check whether final http destination is https
    if http_chain.get("final", "").startswith("https://"):
        out["https_enforced"] = True

    # Suspicious redirect destinations
    for hop in (http_chain.get("chain") or []) + (https_chain.get("chain") or []):
        loc = hop.get("location")
        if not loc:
            continue
        target_host = urlparse(loc).hostname or ""
        if target_host and target_host != domain and not target_host.endswith("." + domain):
            out["chain_issues"].append(
                f"Cross-domain redirect to {target_host} (from {hop['url']})"
            )

    # Host header handling — send a mismatched host and observe reflection
    try:
        import socket
        spoof_host = f"host-header-probe.{domain}"
        # Use requests directly; safe_get resolves real host but we override Host header.
        from utils.validators import assert_safe_for_fetch
        assert_safe_for_fetch(domain)
        r = requests.get(
            f"https://{domain}",
            headers={"Host": spoof_host},
            timeout=8, allow_redirects=False, verify=True,
        )
        reflected = spoof_host in (r.text or "")[:5000] or spoof_host in str(r.headers)
        if reflected:
            out["host_header_notes"].append(
                "Arbitrary Host header value appears reflected in response — investigate."
            )
        else:
            out["host_header_notes"].append(
                "No obvious Host header reflection observed (informational only)."
            )
    except Exception as exc:  # noqa: BLE001
        out["host_header_notes"].append(f"Host header probe skipped: {exc}")

    return out