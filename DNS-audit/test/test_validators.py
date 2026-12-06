import pytest

from utils.validators import (
    normalize_target, ValidationError, is_safe_ip,
    assert_safe_for_fetch, set_allowlist,
)


def test_normalize_simple():
    assert normalize_target("example.com") == "example.com"
    assert normalize_target("https://example.com/path") == "example.com"
    assert normalize_target("HTTP://Example.COM./") == "example.com"


def test_normalize_rejects_ip():
    with pytest.raises(ValidationError):
        normalize_target("1.2.3.4")


def test_normalize_rejects_bare_label():
    with pytest.raises(ValidationError):
        normalize_target("localhost")


def test_normalize_empty():
    with pytest.raises(ValidationError):
        normalize_target("")


def test_allowlist_enforced():
    set_allowlist(["example.com"])
    try:
        normalize_target("example.com")
        with pytest.raises(ValidationError):
            normalize_target("other.com")
    finally:
        set_allowlist(None)


def test_is_safe_ip():
    assert is_safe_ip("8.8.8.8") is True
    assert is_safe_ip("127.0.0.1") is False
    assert is_safe_ip("10.0.0.1") is False
    assert is_safe_ip("169.254.1.1") is False
    assert is_safe_ip("::1") is False
    assert is_safe_ip("nonsense") is False


def test_assert_safe_for_fetch_loopback():
    with pytest.raises(ValidationError):
        assert_safe_for_fetch("127.0.0.1")
    with pytest.raises(ValidationError):
        assert_safe_for_fetch("http://localhost/")