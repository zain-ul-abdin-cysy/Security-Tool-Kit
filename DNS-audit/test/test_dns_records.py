from unittest.mock import patch

import pytest

from modules import dns_records
from utils.helpers import DnsResult


def test_enumerate_core_queries_all_types():
    from config import ENUM_ALL_RECORDS
    seen = set()

    def q(h, t, r=None, **kw):
        seen.add(t.upper())
        return DnsResult(host=h, rtype=t, status="empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.enumerate_core("example.com")

    for rt in ENUM_ALL_RECORDS:
        assert rt.upper() in seen, f"{rt} not queried"
    assert "PTR" in out["records"]


def test_enumerate_core_statuses_uniform_shape():
    def q(h, t, r=None, **kw):
        return DnsResult(host=h, rtype=t, status="empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.enumerate_core("example.com")

    required = {"values", "parsed", "ttl", "status", "rcode",
                "error", "elapsed_ms"}
    for rtype, st in out["statuses"].items():
        assert set(st.keys()) >= required, f"{rtype} missing keys"


def test_enumerate_core_ptr_only_when_a_exists():
    def q(h, t, r=None, **kw):
        if t.upper() == "A" and h == "example.com":
            return DnsResult(host=h, rtype=t, status="ok",
                             records=["192.0.2.1"])
        if t.upper() == "PTR":
            return DnsResult(host=h, rtype=t, status="ok",
                             records=["host.example."])
        return DnsResult(host=h, rtype=t, status="empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.enumerate_core("example.com")
    assert out["records"]["PTR_A"] == ["host.example."]


def test_enumerate_core_no_a_no_ptr_query():
    seen = set()

    def q(h, t, r=None, **kw):
        seen.add((t.upper(), h))
        return DnsResult(host=h, rtype=t, status="empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        dns_records.enumerate_core("example.com")
    assert not any(t == "PTR" for t, _ in seen)


def test_dangling_no_cname():
    with patch("modules.dns_records.query_ex",
               side_effect=lambda h, t, r=None, **kw:
                   DnsResult(h, t, "empty")):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "no_cname"
    assert out["dangling"] is False


def test_dangling_valid():
    def q(h, t, r=None, **kw):
        if t == "CNAME" and h == "example.com":
            return DnsResult(h, t, "ok", ["t.example."])
        if t == "CNAME":
            return DnsResult(h, t, "empty")
        if t in ("A", "AAAA"):
            return DnsResult(h, t, "ok", ["1.2.3.4"])
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "valid"


def test_dangling_nxdomain_target():
    def q(h, t, r=None, **kw):
        if t == "CNAME" and h == "example.com":
            return DnsResult(h, t, "ok", ["gone.example."])
        if t == "CNAME":
            return DnsResult(h, t, "nxdomain")
        if t in ("A", "AAAA"):
            return DnsResult(h, t, "nxdomain")
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "dangling"
    assert out["dangling"] is True


def test_dangling_loop_is_inconclusive():
    def q(h, t, r=None, **kw):
        if t == "CNAME" and h == "a.example":
            return DnsResult(h, t, "ok", ["b.example."])
        if t == "CNAME" and h == "b.example":
            return DnsResult(h, t, "ok", ["a.example."])
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.detect_dangling_cname("a.example")
    assert out["status"] == "inconclusive"
    assert out["final_status"] == "loop"


def test_dangling_timeout_is_inconclusive():
    with patch("modules.dns_records.query_ex",
               side_effect=lambda h, t, r=None, **kw:
                   DnsResult(h, t, "timeout")):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "inconclusive"


def test_dangling_servfail_is_inconclusive():
    with patch("modules.dns_records.query_ex",
               side_effect=lambda h, t, r=None, **kw:
                   DnsResult(h, t, "servfail")):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "inconclusive"


def test_dangling_nodata_final_is_inconclusive():
    def q(h, t, r=None, **kw):
        if t == "CNAME" and h == "example.com":
            return DnsResult(h, t, "ok", ["t.example."])
        if t == "CNAME":
            return DnsResult(h, t, "empty")
        if t in ("A", "AAAA"):
            return DnsResult(h, t, "empty")
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.detect_dangling_cname("example.com")
    assert out["status"] == "inconclusive"
    assert out["final_status"] == "nodata"


def test_dangling_depth_exceeded():
    def q(h, t, r=None, **kw):
        if t == "CNAME":
            return DnsResult(h, t, "ok", [f"{h}next."])
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        out = dns_records.detect_dangling_cname("example.com", max_depth=3)
    assert out["status"] == "inconclusive"
    assert out["final_status"] == "depth_exceeded"


def test_query_numeric_uses_type_syntax():
    seen = []

    def q(h, t, r=None, **kw):
        seen.append(t)
        return DnsResult(h, t, "empty")

    with patch("modules.dns_records.query_ex", side_effect=q):
        dns_records.query_numeric("example.com", 65)
    assert "TYPE65" in seen