class AstronomaError(Exception):
    code: str = "INTERNAL"
    http_status: int = 500

    def __init__(self, message: str, *, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.retry_after = retry_after


class Unauthenticated(AstronomaError):
    code = "UNAUTHENTICATED"
    http_status = 401


class PermissionDenied(AstronomaError):
    code = "PERMISSION_DENIED"
    http_status = 403


class NotFound(AstronomaError):
    code = "NOT_FOUND"
    http_status = 404


class Conflict(AstronomaError):
    code = "CONFLICT"
    http_status = 409


class PayloadTooLarge(AstronomaError):
    code = "PAYLOAD_TOO_LARGE"
    http_status = 413


class ChecksumMismatch(AstronomaError):
    code = "CHECKSUM_MISMATCH"
    http_status = 422

    def __init__(self, expected: str, actual: str) -> None:
        super().__init__(f"checksum mismatch: expected {expected}, got {actual}")
        self.expected = expected
        self.actual = actual


class RateLimited(AstronomaError):
    code = "RATE_LIMITED"
    http_status = 429

    def __init__(self, retry_after: int) -> None:
        super().__init__("rate limit exceeded", retry_after=retry_after)


class StorageFull(AstronomaError):
    code = "STORAGE_FULL"
    http_status = 507


class UpstreamUnavailable(AstronomaError):
    code = "UPSTREAM_UNAVAILABLE"
    http_status = 503

    def __init__(self, message: str = "upstream unavailable", *, retry_after: int = 5) -> None:
        super().__init__(message, retry_after=retry_after)
