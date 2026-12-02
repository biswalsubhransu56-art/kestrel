"""Exception types shared across modules. Each carries an HTTP status and a stable code."""

from __future__ import annotations


class KestrelError(Exception):
    code = "internal_error"
    status = 500

    def __init__(self, message: str = "") -> None:
        super().__init__(message or self.code)
        self.message = message or self.code


class ConfigError(KestrelError):
    code = "config_error"


class ParseError(KestrelError):
    code = "parse_error"
    status = 422


class InvalidRequestError(KestrelError):
    code = "invalid_request"
    status = 400


class UnauthorizedError(KestrelError):
    code = "unauthorized"
    status = 401


class ForbiddenError(KestrelError):
    code = "forbidden"
    status = 403


class NotFoundError(KestrelError):
    code = "not_found"
    status = 404


class ConflictError(KestrelError):
    code = "conflict"
    status = 409


class PayloadTooLargeError(KestrelError):
    code = "payload_too_large"
    status = 413


class RateLimitedError(KestrelError):
    code = "rate_limited"
    status = 429

    def __init__(self, message: str = "", retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class ProviderError(KestrelError):
    """The model backend failed or returned something unusable."""

    code = "provider_error"
    status = 502


class TriageError(KestrelError):
    code = "triage_error"
