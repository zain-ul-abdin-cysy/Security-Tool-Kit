#!/usr/bin/env python3
"""
DNS Audit Toolkit — pure DNS security assessment.
Ethical use only — assess only domains you own or have written authorization to test.
"""

import argparse
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from jinja2 import Environment, FileSystemLoader, select_autoescape

from config import REPORTS_DIR, TEMPLATES_DIR, MAX_PARALLEL_WORKERS, DKIM_SELECTORS
from utils.logger import get_logger
from utils.validators import normalize_target, ValidationError
from utils.helpers import reset_dns_budget, now_iso

from modules import (
    dns_records, email_security, dnssec, specialized_dns,
    covert_channel, deceptive_domains, risk_scoring,
)

log = get_logger("main")

BANNER = r"""
┌──────────────────────────────────────────────────────────────────┐
│  DNS Audit Toolkit v1.0                                          │
│  Ethical use only — authorized targets only.                     │
└──────────────────────────────────────────────────────────────────┘
"""


def banner():
    print(BANNER)


def progress(msg):
    print(f"[+] {msg}")


def run_scan(domain: str) -> dict:
    reset_dns_budget()
    results = {
        "meta": {
            "target": domain,
            "scan_id": str(uuid.uuid4()),
            "started_at": now_iso(),
            "tool_version": "1.0",
        }
    }

    progress("DNS reconnaissance")
    progress("Email security analysis")
    progress("DNSSEC assessment")
    progress("Specialized DNS enumeration")

    tasks = {
        "dns_core": lambda: dns_records.enumerate_core(domain),
        "email": lambda: email_security.assess(domain, DKIM_SELECTORS),
        "dnssec": lambda: dnssec.assess(domain),
        "specialized": lambda: specialized_dns.assess(domain),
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

    progress("Covert channel indicators")
    try:
        results["covert"] = covert_channel.assess(domain)
    except Exception as exc:  # noqa: BLE001
        log.exception("covert failed")
        results["covert"] = {"indicators": [], "error": str(exc)}

    progress("Deceptive domain assessment")
    try:
        results["deceptive"] = deceptive_domains.assess(domain)
    except Exception as exc:  # noqa: BLE001
        log.exception("deceptive failed")
        results["deceptive"] = {"indicators": [], "error": str(exc)}

    progress("Risk scoring")
    findings = risk_scoring.build_findings(results)
    results["findings"] = findings
    results["scoring"] = risk_scoring.score(findings)
    results["remediation"] = risk_scoring.remediation_list(findings)
    results["meta"]["finished_at"] = now_iso()
    return results


def render_report(results: dict, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    domain = results["meta"]["target"]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H%M%S")
    filepath = os.path.join(output_dir, f"{domain}_{ts}.html")

    css_path = os.path.join(TEMPLATES_DIR, "report.css")
    with open(css_path, "r", encoding="utf-8") as fh:
        stylesheet = fh.read()

    env = Environment(
        loader=FileSystemLoader(TEMPLATES_DIR),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")

    severity_order = ["Critical", "High", "Medium", "Low", "Informational"]
    grouped = {s: [] for s in severity_order}
    for f in results["findings"]:
        grouped.setdefault(f["severity"], []).append(f)

    html = template.render(
        results=results, grouped=grouped, severity_order=severity_order,
        score=results["scoring"], meta=results["meta"], scan_time=now_iso(),
    )

    # Inline the CSS into a <style> block by replacing the placeholder link.
    placeholder = '<link rel="stylesheet" href="report.css" data-inline="true">'
    inline_block = f"<style>\n{stylesheet}\n</style>"
    html = html.replace(placeholder, inline_block)

    with open(filepath, "w", encoding="utf-8") as fh:
        fh.write(html)
    return filepath


def print_summary(results: dict, report_path: str):
    s = results["scoring"]
    print("\nScan completed successfully!\n")
    print(f"Target: {results['meta']['target']}")
    print(f"Security Score: {s['score']}/100 (Grade {s['grade']})")
    print(f"Findings: {len(results['findings'])}")
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        if s["counts"].get(sev):
            print(f"  - {sev}: {s['counts'][sev]}")
    print(f"Report: {report_path}\n")


def interactive_mode() -> str:
    banner()
    print("Enter target domain (e.g., example.com)")
    print("Type 'q' to quit.\n")
    raw = input("Enter target: ").strip()
    if raw.lower() in ("q", "quit", "exit"):
        sys.exit(0)
    return raw


def main():
    parser = argparse.ArgumentParser(description="DNS Audit Toolkit")
    parser.add_argument("--target", "-t", help="Domain to audit")
    parser.add_argument("--output", "-o", default=REPORTS_DIR,
                        help="Output directory for HTML report")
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

    print()
    progress(f"Target: {domain}")
    start = time.time()
    try:
        results = run_scan(domain)
    except Exception as exc:  # noqa: BLE001
        log.exception("scan failed")
        print(f"[!] Scan failed: {exc}", file=sys.stderr)
        sys.exit(2)

    results["meta"]["elapsed_seconds"] = round(time.time() - start, 2)
    progress("Generating HTML report")
    report_path = render_report(results, args.output)
    print_summary(results, report_path)


if __name__ == "__main__":
    main()