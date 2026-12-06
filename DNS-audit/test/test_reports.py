import os
import csv
import pytest

from modules import report_csv, report_pdf


@pytest.fixture
def mock_results():
    return {
        "meta": {
            "target": "example.com", "scan_id": "abc123",
            "started_at": "2026-01-01 12:00:00 UTC",
            "finished_at": "2026-01-01 12:00:05 UTC",
            "elapsed_seconds": 5.0, "tool_version": "2.1",
            "resolvers": ["8.8.8.8"],
        },
        "dns_core": {
            "records": {"A": ["1.2.3.4"], "MX": []},
            "statuses": {
                "A": {"values": ["1.2.3.4"], "ttl": 300, "status": "ok",
                      "rcode": "NOERROR", "error": None, "elapsed_ms": 5,
                      "parsed": []},
                "MX": {"values": [], "ttl": None, "status": "empty",
                       "rcode": "NOERROR", "error": None, "elapsed_ms": 5,
                       "parsed": []},
            }
        },
        "findings": [
            {
                "id": "email-security-aabbccddeeff",
                "title": "Missing SPF record",
                "severity": "High",
                "confidence": "High",
                "status": "confirmed",
                "category": "Email Security",
                "affected_domain": "example.com",
                "evidence": "no v=spf1",
                "detection_method": "TXT query",
                "remediation": "Publish SPF",
                "timestamp": "2026-01-01T12:00:00Z",
            }
        ],
        "scoring": {"score": 88, "grade": "B", "counts": {"High": 1}},
        "history_diff": {
            "status": "compared", "old_timestamp": "2025-12-31",
            "changes": [
                {"type": "IP_A_RECORD_CHANGED", "severity": "Medium",
                 "details": {"added": ["2.2.2.2"], "removed": ["1.1.1.1"]}}
            ],
        },
    }


def test_csv_generation(tmp_path, mock_results):
    paths = report_csv.generate_csv_reports(mock_results, str(tmp_path))
    assert len(paths) == 3  # findings, inventory, history
    for p in paths:
        assert os.path.exists(p)
        assert os.path.getsize(p) > 0

    # Check findings CSV content
    findings_path = next(p for p in paths if "findings" in p)
    with open(findings_path, encoding="utf-8") as f:
        rows = list(csv.reader(f))
        assert rows[0][0] == "ID"
        assert rows[1][1] == "Missing SPF record"
        assert rows[1][2] == "High"

    # Check inventory CSV content
    inv_path = next(p for p in paths if "inventory" in p)
    with open(inv_path, encoding="utf-8") as f:
        rows = list(csv.reader(f))
        assert any(r[0] == "A" and r[1] == "1.2.3.4" for r in rows)
        assert any(r[0] == "MX" and r[1] == "(none)" for r in rows)


def test_pdf_generation(tmp_path, mock_results):
    # Skip if reportlab not installed
    pytest.importorskip("reportlab")
    path = report_pdf.generate_pdf_report(mock_results, str(tmp_path))
    assert os.path.exists(path)
    assert os.path.getsize(path) > 1000  # real PDF should be larger than 1KB
    with open(path, "rb") as f:
        header = f.read(5)
    assert header == b"%PDF-"  # PDF magic bytes