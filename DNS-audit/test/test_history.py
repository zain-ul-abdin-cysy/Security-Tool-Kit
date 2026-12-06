import json
import os
import pytest
from modules import history

def test_history_save_and_load(tmp_path, monkeypatch):
    # Mock HISTORY_DIR to use a temporary directory
    monkeypatch.setattr("modules.history.HISTORY_DIR", str(tmp_path))
    
    domain = "example.com"
    data = {"meta": {"target": domain, "started_at": "2026-01-01"}}
    
    # Load empty
    assert history.load_history(domain) is None
    
    # Save and reload
    history.save_history(domain, data)
    loaded = history.load_history(domain)
    assert loaded is not None
    assert loaded["meta"]["target"] == domain


def test_diff_scans_no_previous():
    new = {}
    diff = history.diff_scans(None, new)
    assert diff["status"] == "no_previous_scan"


def test_diff_scans_ip_changes():
    old = {
        "dns_core": {"records": {"A": ["1.1.1.1"], "NS": ["ns1"], "MX": []}},
        "dnssec": {"validation_status": "unsigned"},
        "scoring": {"score": 90},
        "meta": {"started_at": "2026-01-01"}
    }
    new = {
        "dns_core": {"records": {"A": ["2.2.2.2"], "NS": ["ns1"], "MX": []}},
        "dnssec": {"validation_status": "unsigned"},
        "scoring": {"score": 90},
        "meta": {"started_at": "2026-01-02"}
    }
    
    diff = history.diff_scans(old, new)
    assert diff["status"] == "compared"
    
    ip_change = next((c for c in diff["changes"] if c["type"] == "IP_A_RECORD_CHANGED"), None)
    assert ip_change is not None
    assert "2.2.2.2" in ip_change["details"]["added"]
    assert "1.1.1.1" in ip_change["details"]["removed"]


def test_diff_scans_dnssec_enabled():
    old = {
        "dns_core": {"records": {"A": [], "NS": [], "MX": []}},
        "dnssec": {"validation_status": "unsigned"},
        "scoring": {"score": 80},
        "meta": {"started_at": "2026-01-01"}
    }
    new = {
        "dns_core": {"records": {"A": [], "NS": [], "MX": []}},
        "dnssec": {"validation_status": "valid"},
        "scoring": {"score": 95},
        "meta": {"started_at": "2026-01-02"}
    }
    
    diff = history.diff_scans(old, new)
    dnssec_change = next((c for c in diff["changes"] if c["type"] == "DNSSEC_STATUS_CHANGED"), None)
    assert dnssec_change is not None
    assert dnssec_change["details"]["old"] == "unsigned"
    assert dnssec_change["details"]["new"] == "valid"
    assert dnssec_change["severity"] == "Info"