"""Custom domain exceptions for VeriFlow Pro."""

from __future__ import annotations


class VeriFlowError(Exception):
    """Base exception for VeriFlow Pro."""


class SecurityValidationError(VeriFlowError):
    """Raised when a URL, IP address, redirect, or input fails security checks."""


class SSRFBlockedError(SecurityValidationError):
    """Raised when SSRF protection blocks a prohibited destination or DNS resolution."""


class AuthorizationRequiredError(SecurityValidationError):
    """Raised when target audit authorization was not explicitly confirmed."""


class OpenAPIIngestionError(VeriFlowError):
    """Raised when OpenAPI specification retrieval or parsing fails."""


class RateLimitExceededError(VeriFlowError):
    """Raised when client or global concurrency limits are exceeded."""


class AuditNotFoundError(VeriFlowError):
    """Raised when an audit ID cannot be found."""


class ArtifactNotFoundError(VeriFlowError):
    """Raised when an artifact ID cannot be found."""
