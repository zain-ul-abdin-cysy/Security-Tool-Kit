#!/usr/bin/env python3
"""
DNS Audit Toolkit — DNS-only security assessment.
Ethical use only — assess only domains you own or have written authorization to test.
"""

import argparse
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config import (
    REPORTS_DIR, TEMPLATES_DIR, MAX_PARALLEL_WORKERS, DKIM_SELECTORS,
    SEVERITY_ORDER, DEFAULT_RESOLVERS,
)
from utils.logger import get_logger
from utils.validators import normalize_target, ValidationError
from utils.helpers import reset_dns_budget, now_iso, make_resolver, dns_queries_used
from utils import helpers as dns_helpers

from modules import (
    dns_records, email_security, dnssec, specialized_dns,
    covert_channel, deceptive_domains, risk_scoring,
)

log = get_logger("main")

BANNER = r"""
┌──────────────────────────────────────────────────────────────────┐
│  DNS Audit Toolkit v2.0                                          │
│  DNS-only security assessment — authorized targets only.         │
└──────────────────────────────────────────────────────────────────┘
"""


def banner():
    print(BANNER)


def progress(msg):
    print(f"[+] {msg}")


def _json_safe(obj):
    """Coerce dnspython and non-JSON types to JSON-serializable values."""
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    try:
        return str(obj)
    except Exception:  # noqa: BLE001
        return repr(obj)


def run_scan(domain: str, resolvers: list[str] | None = None,
             compare_to: list[str] | None = None) -> dict:
    reset_dns_budget()
    dns_helpers.clear_dns_cache()

    shared_resolver = make_resolver(resolvers or DEFAULT_RESOLVERS)

    results = {
        "meta": {
            "target": domain,
            "scan_id": str(uuid.uuid4()),
            "started_at": now_iso(),
            "tool_version": "2.0",
            "resolvers": list(shared_resolver.nameservers),
        }
    }

    progress("Domain validation")
    progress("Common DNS enumeration")
    progress("Email authentication analysis")
    progress("DNSSEC assessment")
    progress("Specialized DNS enumeration")

    tasks = {
        "dns_core":   lambda: dns_records.enumerate_core(domain, shared_resolver),
        "email":      lambda: email_security.assess(domain, DKIM_SELECTORS, shared_resolver),
        "dnssec":     lambda: dnssec.assess(domain, shared_resolver),
        "specialized": lambda: specialized_dns.assess(domain, shared_resolver),
        "dangling_cname": lambda: dns_records.detect_dangling_cname(domain, shared_resolver),
    }

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_WORKERS) as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                results[name] = fut.result()
            except Exception as exc:  # noqa: BLE001
                log.exception("module %s failed", name)
                results[name] = {"error": str(exc)}

    progress("DNS anomaly detection")
    try:
        results["covert"] = covert_channel.assess(domain, shared_resolver)
    except Exception as exc:  # noqa: BLE001
        log.exception("covert failed")
        results["covert"] = {"indicators": [], "error": str(exc)}

    progress("Domain intelligence")
    try:
        results["deceptive"] = deceptive_domains.assess(domain, compare_to)
    except Exception as exc:  # noqa: BLE001
        log.exception("deceptive failed")
        results["deceptive"] = {"indicators": [], "error": str(exc)}

    progress("Risk analysis")
    findings = risk_scoring.build_findings(results)
    results["findings"] = findings
    results["scoring"] = risk_scoring.score(findings)
    results["remediation"] = risk_scoring.remediation_list(findings)

    # Coverage stats
    results["coverage"] = {
        "dns_queries_used": dns_queries_used(),
        "modules_completed": [k for k in tasks if k in results and "error" not in results[k]],
        "modules_failed": [k for k in tasks if "error" in results.get(k, {})],
        "checks_skipped": _skipped_checks(results),
    }

    results["meta"]["finished_at"] = now_iso()
    return results


def _skipped_checks(results: dict) -> list[str]:
    skipped = []
    email = results.get("email") or {}
    if email.get("dkim", {}).get("conclusive") is False:
        skipped.append("DKIM selectors not discovered — cannot confirm DKIM presence.")
    if (results.get("covert") or {}).get("wildcard_detected") is None:
        skipped.append("Wildcard DNS — indeterminate (timeout / no answer).")
    if (results.get("dnssec") or {}).get("crypto_valid") is None:
        skipped.append("DNSSEC cryptographic validation — apex RRset unavailable.")
    return skipped


def render_html_report(results: dict, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    domain = results["meta"]["target"]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    filepath = os.path.join(output_dir, f"{domain}_{ts}.html")

    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")

    grouped = {s: [] for s in SEVERITY_ORDER}
    for f in results["findings"]:
        grouped.setdefault(f["severity"], []).append(f)

    html = template.render(
        results=results,
        grouped=grouped,
        severity_order=SEVERITY_ORDER,
        score=results["scoring"],
        meta=results["meta"],
        scan_time=now_iso(),
    )

    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write(html)
    return filepath


def render_json_report(results: dict, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    domain = results["meta"]["target"]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    filepath = os.path.join(output_dir, f"{domain}_{ts}.json")
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(_json_safe(results), fh, indent=2)
    return filepath


def print_summary(results: dict, html_path: str, json_path: str):
    s = results["scoring"]
    print("\nScan completed successfully!\n")
    print(f"Target: {results['meta']['target']}")
    print(f"Resolvers: {results['meta'].get('resolvers')}")
    print(f"Security Score: {s['score']}/100 (Grade {s['grade']})")
    print(f"Findings: {len(results['findings'])}")
    for sev in SEVERITY_ORDER:
        if s["counts"].get(sev):
            print(f"  - {sev}: {s['counts'][sev]}")
    cov = results.get("coverage", {})
    print(f"DNS queries used: {cov.get('dns_queries_used')}")
    if cov.get("checks_skipped"):
        print("Skipped / indeterminate:")
        for sk in cov["checks_skipped"]:
            print(f"  - {sk}")
    print(f"HTML report: {html_path}")
    print(f"JSON report: {json_path}\n")


def interactive_mode() -> str:
    banner()
    print("Enter target domain (e.g., example.com)")
    print("Type 'q' to quit.\n")
    raw = input("Enter target: ").strip()
    if raw.lower() in ("q", "quit", "exit"):
        sys.exit(0)
    return raw


def _parse_csv(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [v.strip() for v in value.split(",") if v.strip()]


def main():
    parser = argparse.ArgumentParser(description="DNS Audit Toolkit v2.0")
    parser.add_argument("--target", "-t", help="Domain to audit")
    parser.add_argument("--resolver", "-r",
                        help="Comma-separated resolver IPs (default: system)")
    parser.add_argument("--output", "-o", default=REPORTS_DIR,
                        help="Output directory for reports")
    parser.add_argument("--compare", help="Comma-separated known-good domains")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress progress output")
    args = parser.parse_args()

    global progress
    if args.quiet:
        progress = lambda msg: None  # noqa: E731

    raw = args.target if args.target else interactive_mode()

    try:
        domain = normalize_target(raw)
    except ValidationError as exc:
        print(f"[!] Invalid target: {exc}", file=sys.stderr)
        sys.exit(1)

    resolvers = _parse_csv(args.resolver)
    compare_to = _parse_csv(args.compare)

    print()
    progress(f"Target: {domain}")
    start = time.time()
    try:
        results = run_scan(domain, resolvers=resolvers, compare_to=compare_to)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001
        log.exception("scan failed")
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        sys.exit(2)

    results["meta"]["elapsed_seconds"] = round(time.time() - start, 2)

    progress("HTML report generation")
    html_path = render_html_report(results, args.output)
    progress("JSON report generation")
    json_path = render_json_report(results, args.output)

    print_summary(results, html_path, json_path)


if __name__ == "__main__":
    main()