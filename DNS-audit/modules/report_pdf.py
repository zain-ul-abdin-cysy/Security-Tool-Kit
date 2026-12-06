"""PDF report generation using reportlab."""

import os
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

from utils.logger import get_logger

log = get_logger("report_pdf")

SEVERITY_COLORS = {
    "Critical": colors.red,
    "High": colors.orange,
    "Medium": colors.goldenrod,
    "Low": colors.blue,
    "Informational": colors.gray,
}


def _header_footer(canvas, doc):
    canvas.saveState()
    # Header
    canvas.setFont("Helvetica-Bold", 9)
    canvas.setFillColor(colors.gray)
    canvas.drawString(inch, A4[1] - 0.5 * inch, "DNS Audit Toolkit v2.1")
    # Footer
    canvas.setFont("Helvetica", 8)
    page_num = f"Page {doc.page}"
    canvas.drawRightString(A4[0] - inch, 0.5 * inch, page_num)
    canvas.restoreState()


def generate_pdf_report(results: dict, output_dir: str) -> str:
    os.makedirs(output_dir, exist_ok=True)
    domain = results["meta"]["target"]
    ts = results["meta"]["started_at"].replace(":", "").replace(" ", "_")
    filepath = os.path.join(output_dir, f"{domain}_{ts}.pdf")

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        rightMargin=0.75 * inch, leftMargin=0.75 * inch,
        topMargin=1 * inch, bottomMargin=0.75 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Title", parent=styles["Heading1"],
        fontSize=22, spaceAfter=12, alignment=1,
    )
    h2_style = ParagraphStyle(
        "H2", parent=styles["Heading2"],
        fontSize=14, spaceBefore=18, spaceAfter=8,
        textColor=colors.HexColor("#1f3a5f"),
    )
    body_style = styles["BodyText"]
    small_style = ParagraphStyle("Small", parent=body_style, fontSize=8)

    story = []

    # --- Cover / Executive Summary ---
    story.append(Paragraph(f"DNS Security Report", title_style))
    story.append(Paragraph(f"Target: <b>{domain}</b>", styles["Heading2"]))
    story.append(Spacer(1, 0.2 * inch))

    meta = results["meta"]
    scoring = results["scoring"]
    
    summary_data = [
        ["Metric", "Value"],
        ["Scan ID", meta.get("scan_id", "")[:8]],
        ["Scan Date", meta.get("started_at", "")],
        ["Elapsed Time", f"{meta.get('elapsed_seconds', 0)}s"],
        ["Security Score", f"{scoring['score']}/100 (Grade {scoring['grade']})"],
        ["Total Findings", str(len(results.get("findings", [])))],
        ["DNS Queries Used", str(results.get("coverage", {}).get("dns_queries_used", 0))],
    ]
    t = Table(summary_data, colWidths=[2 * inch, 4 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a5f")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.3 * inch))

    # Severity Distribution
    story.append(Paragraph("Severity Distribution", h2_style))
    counts = scoring.get("counts", {})
    sev_data = [["Critical", "High", "Medium", "Low", "Info"]]
    sev_row = [
        str(counts.get("Critical", 0)),
        str(counts.get("High", 0)),
        str(counts.get("Medium", 0)),
        str(counts.get("Low", 0)),
        str(counts.get("Informational", 0)),
    ]
    sev_data.append(sev_row)
    t = Table(sev_data, colWidths=[1.1 * inch] * 5)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.2 * inch))

    # --- Findings ---
    story.append(PageBreak())
    story.append(Paragraph("Findings", h2_style))
    
    findings = results.get("findings", [])
    if not findings:
        story.append(Paragraph("No findings detected.", body_style))
    else:
        for f in findings:
            sev_color = SEVERITY_COLORS.get(f["severity"], colors.gray)
            story.append(Paragraph(
                f'<font color="{sev_color.hexval()}"><b>[{f["severity"]}]</b></font> '
                f'<b>{f["title"]}</b> <font size="8" color="gray">({f["id"]})</font>',
                body_style,
            ))
            story.append(Paragraph(f"<i>Affected:</i> {f.get('affected_domain', domain)}", small_style))
            story.append(Paragraph(f"<i>Evidence:</i> {f.get('evidence', '—')}", small_style))
            story.append(Paragraph(f"<i>Remediation:</i> {f.get('remediation', '—')}", small_style))
            story.append(Spacer(1, 0.1 * inch))

    # --- Historical Changes ---
    hist = results.get("history_diff", {})
    if hist.get("changes"):
        story.append(PageBreak())
        story.append(Paragraph("Historical Changes", h2_style))
        story.append(Paragraph(
            f"Compared against: {hist.get('old_timestamp', 'unknown')}",
            small_style,
        ))
        for c in hist["changes"]:
            story.append(Paragraph(
                f"<b>{c['type']}</b> ({c['severity']}): {c['details']}",
                body_style,
            ))

    # --- Appendix: Raw Records ---
    story.append(PageBreak())
    story.append(Paragraph("Appendix: Core DNS Records", h2_style))
    records_data = [["Type", "Values", "TTL"]]
    for rtype, st in results.get("dns_core", {}).get("statuses", {}).items():
        vals = ", ".join(st.get("values", [])) or "(none)"
        records_data.append([rtype, vals, str(st.get("ttl") or "—")])
    t = Table(records_data, colWidths=[1 * inch, 4.5 * inch, 0.8 * inch])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.gray),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("WORDWRAP", (0, 0), (-1, -1), True),
    ]))
    story.append(t)

    doc.build(story, onFirstPage=_header_footer, onLaterPages=_header_footer)
    return filepath