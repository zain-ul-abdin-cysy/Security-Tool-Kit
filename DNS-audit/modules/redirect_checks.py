"""Redirect chain, HTTP→HTTPS enforcement, host-header, open-redirect indicators.

NOT integrated into main.py — requires HTTPS network access; keep disabled
until explicitly enabled by the operator.
"""

from urllib.parse import urlparse, urljoin

from config import MAX_REDIRECTS
from modules.web_security import safe_get, UnsafeFetchError
from utils.validators import assert_safe_for_fetch, ValidationError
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
            assert_safe_for_fetch(url)
            resp = safe_get(url, allow_redirects=False)
        except (UnsafeFetchError, ValidationError) as exc:
            return {"chain": chain, "error": f"unsafe: {exc}", "final": url}
        except Exception as exc:  # noqa: BLE001
            return {"chain": chain, "error": str(exc), "final": url}
        loc = resp.headers.get("Location")
        entry = {"url": url, "status": resp.status_code, "location": loc}
        chain.append(entry)
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            url = urljoin(url, loc)
            continue
        return {"chain": chain, "loop": False, "final": url}
    return {"chain": chain, "error": "max redirects reached", "final": url}


def assess(domain: str) -> dict:
    out = {
        "http_chain": None, "https_chain": None,
        "https_enforced": False, "chain_issues": [], "host_header_notes": [],
    }
    http_chain = _follow_chain(f"http://{domain}")
    https_chain = _follow_chain(f"https://{domain}")
    out["http_chain"] = http_chain
    out["https_chain"] = https_chain
    if (http_chain.get("final") or "").startswith("https://"):
        out["https_enforced"] = True

    for hop in (http_chain.get("chain") or []) + (https_chain.get("chain") or []):
        loc = hop.get("location")
        if not loc:
            continue
        target_host = urlparse(loc).hostname or ""
        if target_host and target_host != domain \
                and not target_host.endswith("." + domain):
            out["chain_issues"].append(
                f"Cross-domain redirect to {target_host} (from {hop['url']})"
            )

    try:
        spoof_host = f"host-header-probe.{domain}"
        assert_safe_for_fetch(domain)
        r = safe_get(f"https://{domain}",
                     extra_headers={"Host": spoof_host})
        body = (r.text or "")[:5000]
        if spoof_host in body or spoof_host in str(r.headers):
            out["host_header_notes"].append(
                "Arbitrary Host header value appears reflected — investigate."
            )
        else:
            out["host_header_notes"].append(
                "No obvious Host header reflection observed (informational only)."
            )
    except Exception as exc:  # noqa: BLE001
        out["host_header_notes"].append(f"Host header probe skipped: {exc}")
    return out