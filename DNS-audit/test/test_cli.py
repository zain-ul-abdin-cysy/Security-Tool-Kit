from unittest.mock import patch
import sys
from main import main


def _fake_scan_results():
    return {
        "meta": {
            "target": "example.com", "scan_id": "abc12345",
            "started_at": "2026-01-01 12:00:00 UTC",
            "finished_at": "2026-01-01 12:00:05 UTC",
            "elapsed_seconds": 5.0, "tool_version": "2.2",
            "resolvers": ["8.8.8.8"],
        },
        "dns_core": {
            "records": {"A": ["1.2.3.4"]},
            "statuses": {
                "A": {"values": ["1.2.3.4"], "ttl": 300, "status": "ok",
                      "rcode": "NOERROR", "error": None, "elapsed_ms": 5,
                      "parsed": []},
            },
        },
        "findings": [],
        "scoring": {"score": 100, "grade": "A", "counts": {}},
        "history_diff": {"status": "no_previous_scan", "changes": []},
        "coverage": {"dns_queries_used": 0, "modules_completed": [],
                     "modules_failed": [], "checks_skipped": []},
    }


def _run_main(argv, monkeypatch, expect_scan=True):
    """Run main() with given argv and capture run_scan kwargs."""
    monkeypatch.setattr(sys, "argv", ["main.py"] + argv)
    with patch("main.run_scan", return_value=_fake_scan_results()) as mock_scan, \
         patch("main.render_html_report", return_value="dummy.html"):
        try:
            main()
        except SystemExit:
            pass
        if expect_scan:
            return mock_scan.call_args.kwargs
        return None


def test_cli_defaults_no_active_checks(monkeypatch):
    """Default: subdomains=False, axfr=False."""
    kwargs = _run_main(["-t", "example.com", "--format", "html"], monkeypatch)
    assert kwargs["run_subdomains"] is False
    assert kwargs["run_axfr"] is False


def test_cli_subdomains_opt_in(monkeypatch):
    """--subdomains enables only subdomain enumeration."""
    kwargs = _run_main(
        ["-t", "example.com", "--subdomains", "--format", "html"],
        monkeypatch,
    )
    assert kwargs["run_subdomains"] is True
    assert kwargs["run_axfr"] is False


def test_cli_axfr_opt_in(monkeypatch):
    """--axfr enables only AXFR testing."""
    kwargs = _run_main(
        ["-t", "example.com", "--axfr", "--format", "html"],
        monkeypatch,
    )
    assert kwargs["run_subdomains"] is False
    assert kwargs["run_axfr"] is True


def test_cli_both_active_checks(monkeypatch):
    """Both flags can be combined."""
    kwargs = _run_main(
        ["-t", "example.com", "--subdomains", "--axfr", "--format", "html"],
        monkeypatch,
    )
    assert kwargs["run_subdomains"] is True
    assert kwargs["run_axfr"] is True


def test_cli_no_subdomains_after_subdomains(monkeypatch):
    """--subdomains --no-subdomains: last wins (argparse store_false)."""
    kwargs = _run_main(
        ["-t", "example.com", "--subdomains", "--no-subdomains",
         "--format", "html"],
        monkeypatch,
    )
    assert kwargs["run_subdomains"] is False
    assert kwargs["run_axfr"] is False