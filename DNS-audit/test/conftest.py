import pytest

@pytest.fixture(autouse=True)
def _reset_budget_and_cache():
    """Reset global DNS budget & cache between tests."""
    from utils import helpers
    helpers.reset_dns_budget()
    helpers.clear_dns_cache()
    yield
    helpers.reset_dns_budget()
    helpers.clear_dns_cache()


@pytest.fixture
def dns_result():
    """Factory for building DnsResult in tests."""
    from utils.helpers import DnsResult

    def _make(status="empty", records=None, rtype="A", host="example.com",
              rrset=None):
        return DnsResult(host=host, rtype=rtype, status=status,
                         records=list(records or []), rrset=rrset)
    return _make