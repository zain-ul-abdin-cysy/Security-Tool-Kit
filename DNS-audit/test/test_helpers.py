import threading
from unittest.mock import patch

import pytest

from utils import helpers
from utils.helpers import DnsResult, shannon_entropy, levenshtein


def test_budget_charges_and_resets():
    helpers.reset_dns_budget()
    assert helpers.dns_queries_used() == 0
    helpers._BUDGET.charge(3)
    assert helpers.dns_queries_used() == 3
    helpers.reset_dns_budget()
    assert helpers.dns_queries_used() == 0


def test_budget_exceeded_raises():
    helpers.reset_dns_budget()
    from config import DNS_MAX_QUERIES
    helpers._BUDGET.charge(DNS_MAX_QUERIES)
    from utils.helpers import DnsBudgetExceeded
    with pytest.raises(DnsBudgetExceeded):
        helpers._BUDGET.charge(1)


def test_cache_roundtrip():
    helpers.clear_dns_cache()
    helpers._CACHE.put(("a", "A", ("1.1.1.1",), False),
                       DnsResult("a", "A", "ok", ["1.2.3.4"]))
    got = helpers._CACHE.get(("a", "A", ("1.1.1.1",), False))
    assert got is not None and got.records == ["1.2.3.4"]


def test_cache_expiry(monkeypatch):
    helpers.clear_dns_cache()
    fake_time = [1000.0]
    monkeypatch.setattr("utils.helpers.time.time", lambda: fake_time[0])
    helpers._CACHE.put(("k",), DnsResult("h", "A", "ok"))
    fake_time[0] += 1000
    assert helpers._CACHE.get(("k",)) is None


def test_shannon_entropy():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert 0 < shannon_entropy("abcd") <= 2.0
    assert shannon_entropy("abcdefghij") > 3.0


def test_levenshtein():
    assert levenshtein("abc", "abc") == 0
    assert levenshtein("abc", "abd") == 1
    assert levenshtein("", "abc") == 3
    assert levenshtein("kitten", "sitting") == 3


def test_extract_txt_strings():
    raw = ['"hello" "world"', '"single"', 'bare']
    out = helpers.extract_txt_strings(raw)
    assert out == ["helloworld", "single", "bare"]


def test_query_ex_uses_cache(monkeypatch):
    helpers.clear_dns_cache()
    calls = {"n": 0}

    def fake_do(host, rtype, resolver, want_dnssec):
        calls["n"] += 1
        return DnsResult(host, rtype, "ok", ["1.2.3.4"])

    monkeypatch.setattr("utils.helpers._do_query", fake_do)
    r = helpers.make_resolver(["1.1.1.1"])
    a = helpers.query_ex("example.com", "A", r)
    b = helpers.query_ex("example.com", "A", r)
    assert calls["n"] == 1
    assert a.records == b.records


def test_query_ex_does_not_cache_errors(monkeypatch):
    helpers.clear_dns_cache()
    calls = {"n": 0}

    def fake_do(host, rtype, resolver, want_dnssec):
        calls["n"] += 1
        return DnsResult(host, rtype, "timeout", error="dead")

    monkeypatch.setattr("utils.helpers._do_query", fake_do)
    r = helpers.make_resolver(["1.1.1.1"])
    helpers.query_ex("example.com", "A", r)
    helpers.query_ex("example.com", "A", r)
    assert calls["n"] == 2