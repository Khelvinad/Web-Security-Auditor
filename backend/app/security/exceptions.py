"""Safe errors raised at the outbound security boundary."""


class SecurityError(ValueError):
    """Base error with a stable code and a non-sensitive message."""

    code = "security_error"
    message = "Target validation failed."

    def __init__(self) -> None:
        super().__init__(self.message)


class InvalidTarget(SecurityError):
    code = "invalid_target"
    message = "Invalid or unsupported target URL."


class ScopeDenied(SecurityError):
    code = "scope_denied"
    message = "Target is outside the authorized scope."


class AddressDenied(SecurityError):
    code = "address_denied"
    message = "Destination address is not permitted."


class DNSResolutionError(SecurityError):
    code = "dns_resolution_failed"
    message = "Destination DNS resolution could not be completed."


class SecurityTimeout(SecurityError):
    code = "security_timeout"
    message = "The security operation exceeded its time budget."


class BudgetExceeded(SecurityError):
    code = "budget_exceeded"
    message = "The scan request budget has been exhausted."


class ResponseLimitExceeded(SecurityError):
    code = "response_limit_exceeded"
    message = "The response exceeded a configured size limit."


class TransportError(SecurityError):
    code = "transport_failed"
    message = "The HTTP transfer could not be completed safely."


class CertificateVerificationError(TransportError):
    code = "certificate_verification_failed"
    message = "The destination certificate could not be verified."
