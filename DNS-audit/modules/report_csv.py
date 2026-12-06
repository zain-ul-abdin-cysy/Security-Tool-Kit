"""CSV report generation."""

import csv
import os

from utils.logger import get_logger

log = get_logger("report_csv")


def generate_csv_reports(results: dict, output_dir: str) -> list[str]:
    os.makedirs(output_dir, exist_ok=True)
    domain = results["meta"]["target"]
    ts = results["meta"]["started_at"].replace(":", "").replace(" ", "_")
    base_name = f"{domain}_{ts}"

    paths = []

    # --- 1. Findings CSV ---
    findings_path = os.path.join(output_dir, f"{base_name}_findings.csv")
    with open(findings_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "ID", "Title", "Severity", "Confidence", "Status",
            "Category", "Affected Domain", "Evidence", "Detection Method",
            "Remediation", "Timestamp"
        ])
        for finding in results.get("findings", []):
            writer.writerow([
                finding.get("id", ""),
                finding.get("title", ""),
                finding.get("severity", ""),
                finding.get("confidence", ""),
                finding.get("status", ""),
                finding.get("category", ""),
                finding.get("affected_domain", ""),
                finding.get("evidence", "").replace("\n", " | "),
                finding.get("detection_method", ""),
                finding.get("remediation", ""),
                finding.get("timestamp", ""),
            ])
    paths.append(findings_path)

    # --- 2. DNS Inventory CSV ---
    inv_path = os.path.join(output_dir, f"{base_name}_inventory.csv")
    with open(inv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Record Type", "Value", "TTL", "Status"])
        statuses = results.get("dns_core", {}).get("statuses", {})
        for rtype, st in statuses.items():
            values = st.get("values", [])
            ttl = st.get("ttl", "")
            status = st.get("status", "")
            if not values:
                writer.writerow([rtype, "(none)", ttl, status])
            else:
                for val in values:
                    writer.writerow([rtype, val, ttl, status])
    paths.append(inv_path)

    # --- 3. Historical Changes CSV ---
    hist_path = os.path.join(output_dir, f"{base_name}_history.csv")
    hist = results.get("history_diff", {})
    with open(hist_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Change Type", "Severity", "Details"])
        for change in hist.get("changes", []):
            writer.writerow([
                change.get("type", ""),
                change.get("severity", ""),
                str(change.get("details", "")),
            ])
    paths.append(hist_path)

    return paths