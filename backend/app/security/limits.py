"""Single-scan, monotonic time and attempt budgets."""

from time import monotonic

from app.security.exceptions import BudgetExceeded, SecurityTimeout

SCAN_SECONDS = 30
CONNECT_SECONDS = 3
OPERATION_SECONDS = 5
MAX_HTTP_REQUESTS = 10
MAX_TLS_CONNECTIONS = 4
MAX_REDIRECTS = 5
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 512 * 1024


class ScanBudget:
    """One owner per scan; not a thread-safe shared rate limiter."""

    def __init__(self) -> None:
        self._deadline = monotonic() + SCAN_SECONDS
        self._http = 0
        self._tls = 0
        self._redirects = 0

    @property
    def deadline(self) -> float:
        return self._deadline

    def remaining(self) -> float:
        seconds = self._deadline - monotonic()
        if seconds <= 0:
            raise SecurityTimeout()
        return seconds

    def _timeout_ms(self) -> int:
        milliseconds = int(min(self.remaining(), OPERATION_SECONDS) * 1000)
        # libcurl interprets zero as no timeout.
        if milliseconds < 1:
            raise SecurityTimeout()
        return milliseconds

    def claim_http(self) -> int:
        timeout = self._timeout_ms()
        if self._http >= MAX_HTTP_REQUESTS:
            raise BudgetExceeded()
        self._http += 1
        return timeout

    def claim_tls(self) -> int:
        timeout = self._timeout_ms()
        if self._tls >= MAX_TLS_CONNECTIONS:
            raise BudgetExceeded()
        self._tls += 1
        return timeout

    def claim_redirect(self) -> None:
        self.remaining()
        if self._redirects >= MAX_REDIRECTS:
            raise BudgetExceeded()
        self._redirects += 1
