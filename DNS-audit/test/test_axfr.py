from unittest.mock import patch, MagicMock

import dns.exception

from modules import zone_transfer
from utils.helpers import DnsResult


def test_axfr_no_ns(monkeypatch):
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