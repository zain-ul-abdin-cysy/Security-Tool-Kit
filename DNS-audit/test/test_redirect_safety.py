import pytest
from modules import redirect_checks
from utils.validators import assert_safe_for_fetch, ValidationError

def test_private_ip_rejected():
    with pytest.raises(ValidationError):
        assert_safe_for_fetch("127.0.0.1")

def test_loopback_hostname_rejected():
    with pytest.raises(ValidationError):
        assert_safe_for_fetch("http://localhost/")

def test_redirect_loop_detected(monkeypatch):
    monkeypatch.setattr(
        "modules.redirect_checks.assert_safe_for_fetch",
        lambda u: ["192.0.2.1"],
    )

    class R:
        def __init__(self, s, loc=None):
            self.status_code = s
            self.headers = {"Location": loc} if loc else {}
            self.text = ""

    calls = iter([R(302, "https://example.com/b"),
                  R(302, "https://example.com/a")])
    monkeypatch.setattr(
        "modules.redirect_checks.safe_get",
        lambda *a, **k: next(calls),
    )
    out = redirect_checks._follow_chain("https://example.com/a")
    assert out["loop"] is True