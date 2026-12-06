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
    DEFAULT_REPORT_FORMATS,
)
from utils.logger import get_logger
from utils.validators import normalize_target, ValidationError
from utils.helpers import reset_dns_budget, now_iso, make_resolver, dns_queries_used
from utils import helpers as dns_helpers

from modules import (
    dns_records, email_security, dnssec, specialized_dns,
    covert_channel, deceptive_domains, risk_scoring,
    subdomain_enum, zone_transfer, infrastructure, history,
    report_csv, report_pdf,
)

log = get_logger("main")

BANNER = r"""
┌──────────────────────────────────────────────────────────────────┐
│  DNS Audit Toolkit v2.2                                          │
│  DNS-only security assessment — authorized targets only.         │
└──────────────────────────────────────────────────────────────────┘
"""


def banner():
    print(BANNER)


def progress(msg):
    print(f"[+] {msg}")


def _json_safe(obj):
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    try:
        return str(obj)
    except Exception:
        return repr(obj)


def run_scan(domain: str, resolvers: list[str] | None = None,
             compare_to: list[str] | None = None,
             run_subdomains: bool = False,
             run_axfr: bool = False) -> dict:
    reset_dns_budget()
    dns_helpers.clear_dns_cache()

    shared_resolver = make_resolver(resolvers or DEFAULT_RESOLVERS)

    results = {
        "meta": {
            "target": domain,
            "scan_id": str(uuid.uuid4()),
            "started_at": now_iso(),
            "tool_version": "2.2",
            "resolvers": list(shared_resolver.nameservers),
        }
    }

    progress("Common DNS enumeration")
    progress("Email authentication analysis")
    progress("DNSSEC assessment")
    progress("Specialized DNS enumeration")
    progress("DNS anomaly detection")
    progress("Domain intelligence")

    tasks = {
        "dns_core":   lambda: dns_records.enumerate_core(domain, shared_resolver),
        "email":      lambda: email_security.assess(domain, DKIM_SELECTORS, shared_resolver),
        "dnssec":     lambda: dnssec.assess(domain, shared_resolver),
        "specialized": lambda: specialized_dns.assess(domain, shared_resolver),
        "dangling_cname": lambda: dns_records.detect_dangling_cname(domain, shared_resolver),
        "covert":     lambda: covert_channel.assess(domain, shared_resolver),
        "deceptive":  lambda: deceptive_domains.assess(domain, compare_to),
        "infrastructure": lambda: infrastructure.assess(domain, resolver=shared_resolver),
    }

    if run_subdomains:
        progress("Subdomain enumeration")
        tasks["subdomains"] = lambda: subdomain_enum.enumerate_subdomains(domain, resolver=shared_resolver)
    
    if run_axfr:
        progress("Zone transfer (AXFR) testing")
        tasks["zone_transfer"] = lambda: zone_transfer.test_axfr(domain, resolver=shared_resolver)

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_WORKERS) as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                results[name] = fut.result()
            except Exception as exc:
                log.exception("module %s failed", name)
                results[name] = {"error": str(exc)}

    progress("Risk analysis")
    findings = risk_scoring.build_findings(results)
    results["findings"] = findings
    results["scoring"] = risk_scoring.score(findings)
    results["remediation"] = risk_scoring.remediation_list(findings)

    progress("Historical comparison")
    old_results = history.load_history(domain)
    results["history_diff"] = history.diff_scans(old_results, results)
    history.save_history(domain, results)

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


def print_summary(results: dict, generated_reports: dict):
    s = results["scoring"]
    print("\nScan completed successfully!\n")
    print(f"Target: {results['meta']['target']}")
    print(f"Security Score: {s['score']}/100 (Grade {s['grade']})")
    print(f"Findings: {len(results['findings'])}")
    
    hist = results.get("history_diff", {})
    if hist.get("status") == "no_previous_scan":
        print("Historical Comparison: No previous scan found.")
    elif hist.get("changes"):
        print("Historical Comparison: Changes detected!")
        for change in hist["changes"]:
            print(f"  - {change['type']} (Severity: {change['severity']})")
    else:
        print("Historical Comparison: No changes detected.")

    print("\nGenerated Reports:")
    for fmt, path in generated_reports.items():
        print(f"  [{fmt.upper()}] {path}")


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
    parser = argparse.ArgumentParser(
        description="DNS Audit Toolkit v2.2 — DNS-only security assessment",
    )
    parser.add_argument("--target", "-t", help="Domain to audit")
    parser.add_argument("--resolver", "-r", help="Comma-separated resolver IPs")
    parser.add_argument("--output", "-o", default=REPORTS_DIR,
                        help="Output directory for reports")
    parser.add_argument("--format", "-f", default=",".join(DEFAULT_REPORT_FORMATS),
                        help="Comma-separated output formats: html, json, csv, pdf")
    parser.add_argument("--compare", help="Comma-separated known-good domains")
    parser.add_argument("--subdomains", action="store_true", dest="subdomains",
                        help="Enable subdomain enumeration (sends many queries)")
    parser.add_argument("--no-subdomains", action="store_false", dest="subdomains",
                        help="Explicitly disable subdomain enumeration (default)")
    parser.add_argument("--axfr", action="store_true", dest="axfr",
                        help="Enable Zone Transfer (AXFR) testing")
    parser.add_argument("--no-axfr", action="store_false", dest="axfr",
                        help="Explicitly disable AXFR testing (default)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress progress output")

    # Set safe defaults
    parser.set_defaults(subdomains=False, axfr=False)
    args = parser.parse_args()

    global progress
    if args.quiet:
        progress = lambda msg: None

    raw = args.target if args.target else interactive_mode()

    try:
        domain = normalize_target(raw)
    except ValidationError as exc:
        print(f"[!] Invalid target: {exc}", file=sys.stderr)
        sys.exit(1)

    resolvers = _parse_csv(args.resolver)
    compare_to = _parse_csv(args.compare)
    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]

    print()
    progress(f"Target: {domain}")
    progress(f"Subdomains: {'enabled' if args.subdomains else 'disabled'}")
    progress(f"AXFR: {'enabled' if args.axfr else 'disabled'}")

    start = time.time()
    try:
        results = run_scan(
            domain, 
            resolvers=resolvers, 
            compare_to=compare_to,
            run_subdomains=args.subdomains,
            run_axfr=args.axfr
        )
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        log.exception("scan failed")
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        sys.exit(2)

    results["meta"]["elapsed_seconds"] = round(time.time() - start, 2)

    generated = {}
    if "html" in formats:
        progress("HTML report generation")
        generated["html"] = render_html_report(results, args.output)
    if "json" in formats:
        progress("JSON report generation")
        generated["json"] = render_json_report(results, args.output)
    if "csv" in formats:
        progress("CSV report generation")
        paths = report_csv.generate_csv_reports(results, args.output)
        generated["csv"] = ", ".join(paths)
    if "pdf" in formats:
        progress("PDF report generation")
        generated["pdf"] = report_pdf.generate_pdf_report(results, args.output)

    print_summary(results, generated)


if __name__ == "__main__":
    main()