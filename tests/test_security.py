"""Security tests: SSRF blocking, DNS rebinding defense, redirect validation, redaction, and sanitization."""

from __future__ import annotations

import socket

import httpx
import pytest

from core.config import Settings
from core.exceptions import SecurityValidationError, SSRFBlockedError
from core.security import (
    detect_secrets,
    is_prohibited_ip,
    redact_headers,
    redact_secrets,
    request_with_validated_redirects,
    sanitize_auth_config,
    sanitize_filename,
    validate_target_url,
)
from models.schemas import AuthConfig, AuthType
from tests.conftest import fake_public_dns_resolver


@pytest.mark.parametrize(
    "ip_addr",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ],
)
def test_prohibited_ips_blocked(ip_addr: str) -> None:
    assert is_prohibited_ip(ip_addr) is not None


def test_public_ip_allowed() -> None:
    assert is_prohibited_ip("93.184.216.34") is None
    # RFC 6052 NAT64 wrapping public IPv4 (50.16.217.99) is allowed
    assert is_prohibited_ip("64:ff9b::3210:d963") is None
    # RFC 6052 NAT64 wrapping loopback/metadata/private IPv4 MUST still be blocked
    assert is_prohibited_ip("64:ff9b::7f00:1") is not None
    assert is_prohibited_ip("64:ff9b::a9fe:a9fe") is not None
    assert is_prohibited_ip("64:ff9b::0a00:0001") is not None


def test_ssrf_blocks_loopback_private_and_metadata(test_settings: Settings) -> None:
    for blocked in (
        "http://127.0.0.1:8000/openapi.json",
        "http://localhost:8000/openapi.json",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/spec.json",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_target_url(blocked, settings=test_settings, allow_demo_origin=False)


def test_ssrf_blocks_embedded_credentials(test_settings: Settings) -> None:
    with pytest.raises(SecurityValidationError):
        validate_target_url(
            "https://user:pass@api.example.com/openapi.json",
            settings=test_settings,
            resolver=fake_public_dns_resolver,
        )


def test_dns_rebinding_private_ip_blocked(test_settings: Settings) -> None:
    def malicious_dns(host: str, port: int, type: int = socket.SOCK_STREAM):
        # Simulate public hostname resolving to internal private IP
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]

    with pytest.raises(SSRFBlockedError):
        validate_target_url(
            "https://rebind-attacker.example.com/api",
            settings=test_settings,
            resolver=malicious_dns,
        )


def test_demo_origin_only_allows_configured_demo_port(test_settings: Settings) -> None:
    # Configured demo port 8001 is allowed when explicitly requested
    url, ips = validate_target_url(
        "http://127.0.0.1:8001/openapi.json",
        settings=test_settings,
        allow_demo_origin=True,
    )
    assert url.startswith("http://127.0.0.1:8001")
    assert "127.0.0.1" in ips

    # Self-SSRF to port 8000 must still be blocked even with allow_demo_origin=True
    with pytest.raises(SSRFBlockedError):
        validate_target_url(
            "http://127.0.0.1:8000/api/audits",
            settings=test_settings,
            allow_demo_origin=True,
        )


@pytest.mark.asyncio
async def test_redirect_to_private_network_is_blocked(test_settings: Settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        with pytest.raises(SSRFBlockedError):
            await request_with_validated_redirects(
                client,
                "GET",
                "https://api.example.com/redirect",
                settings=test_settings,
                resolver=fake_public_dns_resolver,
            )


def test_secret_detection_and_redaction() -> None:
    sample = '{"stripe_demo_key": "sk_test_DEMO_ONLY_123456", "token": "Bearer supersecrettokenvalue123"}'
    detections = detect_secrets(sample)
    assert any(d.pattern_name == "Synthetic Demo Secret" for d in detections)
    assert any(d.masked_preview == "sk_test_****3456" for d in detections)

    redacted = redact_secrets(sample, extra_secrets=["my_user_secret_999"])
    assert "sk_test_DEMO_ONLY_123456" not in redacted
    assert "supersecrettokenvalue123" not in redacted
    assert "sk_test_****3456" in redacted


def test_header_and_auth_config_redaction() -> None:
    headers = redact_headers(
        {"Authorization": "Bearer secret_abc_12345", "X-Custom": "safe-value"},
        extra_secrets=["secret_abc_12345"],
    )
    assert headers["Authorization"] == "[REDACTED_HEADER]"
    assert headers["X-Custom"] == "safe-value"

    summary = sanitize_auth_config(
        AuthConfig(auth_type=AuthType.BEARER, header_name="Authorization", token="tok_live_secret_9876")
    )
    assert summary["configured"] is True
    assert "tok_live_secret_9876" not in str(summary)
    assert summary["token_preview"].endswith("9876")


def test_filename_sanitization_prevents_traversal() -> None:
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("regression_suite.py") == "regression_suite.py"
    assert sanitize_filename("bad name;rm -rf.py") == "bad_name_rm_-rf.py"
