import pytest

from app.security import limits
from app.security.exceptions import BudgetExceeded, SecurityTimeout


@pytest.mark.parametrize(
    ("method", "limit"),
    [("claim_http", 10), ("claim_tls", 4), ("claim_redirect", 5)],
)
def test_attempt_caps(method, limit):
    budget = limits.ScanBudget()
    claim = getattr(budget, method)
    for _ in range(limit):
        claim()
    with pytest.raises(BudgetExceeded):
        claim()


def test_operation_timeout_capped_by_remaining_time(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(limits, "monotonic", lambda: now[0])
    budget = limits.ScanBudget()
    assert budget.claim_http() == 5000
    now[0] = 128.0
    assert budget.claim_http() == 2000
    now[0] = 130.0
    with pytest.raises(SecurityTimeout):
        budget.claim_http()


def test_submillisecond_timeout_never_becomes_unlimited(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(limits, "monotonic", lambda: now[0])
    budget = limits.ScanBudget()
    now[0] = 129.9999
    with pytest.raises(SecurityTimeout):
        budget.claim_http()
