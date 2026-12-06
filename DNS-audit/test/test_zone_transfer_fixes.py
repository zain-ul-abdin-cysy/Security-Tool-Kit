from unittest.mock import patch, MagicMock
import dns.exception
from modules import zone_transfer
from utils.helpers import DnsResult


def test_axfr_no_ns():
    def q(h, t, r=None, **kw):
        return DnsResult(h, t, "empty")
    with patch("modules.zone_transfer.query_ex", side_effect=q):
        out = zone_transfer.test_axfr("example.com")
    assert out["status"] == "no_ns"


def test_axfr_refused(monkeypatch):
    def q(h, t, r=None, **kw):
        if t == "NS":
            return DnsResult(h, t, "ok", ["ns1.example.com."])
        if h == "ns1.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["192.0.2.1"])
        return DnsResult(h, t, "empty")
    monkeypatch.setattr(
        "dns.query.xfr", MagicMock(side_effect=dns.exception.FormError)
    )
    with patch("modules.zone_transfer.query_ex", side_effect=q):
        out = zone_transfer.test_axfr("example.com")
    assert out["status"] == "secure"


def test_axfr_all_timeouts_inconclusive(monkeypatch):
    def q(h, t, r=None, **kw):
        if t == "NS":
            return DnsResult(h, t, "ok", ["ns1.example.com."])
        if h == "ns1.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["192.0.2.1"])
        return DnsResult(h, t, "empty")
    monkeypatch.setattr(
        "dns.query.xfr", MagicMock(side_effect=dns.exception.Timeout)
    )
    with patch("modules.zone_transfer.query_ex", side_effect=q):
        out = zone_transfer.test_axfr("example.com")
    assert out["status"] == "inconclusive"


def test_axfr_mixed_results_success(monkeypatch):
    """If one NS times out and another is vulnerable, flag vulnerable."""
    def q(h, t, r=None, **kw):
        if t == "NS":
            return DnsResult(h, t, "ok", ["ns1.example.com.", "ns2.example.com."])
        if h == "ns1.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["192.0.2.1"])
        if h == "ns2.example.com" and t == "A":
            return DnsResult(h, t, "ok", ["192.0.2.2"])
        return DnsResult(h, t, "empty")

    # v2.2: mock the new streaming helper, not the removed _extract_records.
    def fake_read(ip, domain):
        if ip == "192.0.2.1":
            raise dns.exception.Timeout
        # ns2 allows zone transfer
        return ["rec1", "rec2"], False

    monkeypatch.setattr("modules.zone_transfer._read_axfr_with_limits", fake_read)

    with patch("modules.zone_transfer.query_ex", side_effect=q):
        out = zone_transfer.test_axfr("example.com")

    assert out["status"] == "vulnerable"
    assert out["stats"]["success"] == 1
    assert out["stats"]["timeout"] == 1