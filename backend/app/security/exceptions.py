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
