"""First-class security controls: SSRF protection, DNS rebinding defense, secret redaction, and rate limiting."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from core.config import Settings, get_settings
from core.exceptions import SecurityValidationError, SSRFBlockedError
from models.schemas import AuthConfig, AuthType, SecretDetection

# CGNAT (RFC 6598) and Benchmark/NAT64 (RFC 6052) networks
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NETWORK = ipaddress.ip_network("198.18.0.0/15")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")

_PROHIBITED_HOSTNAMES = {
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "169.254.169.254",
    "localhost.localdomain",
}

_SAFE_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

# Secret detection patterns (ordered from highest specificity to generic)
_SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], float]] = [
    ("Synthetic Demo Secret", re.compile(r"\bsk_test_[A-Za-z0-9_]{8,}\b"), 0.99),
    ("Live API Secret Key", re.compile(r"\bsk_live_[A-Za-z0-9_]{8,}\b"), 0.99),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.98),
    ("GitHub Personal Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), 0.97),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), 0.96),
    (
        "Private Key Material",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        0.99,
    ),
    (
        "JWT Bearer Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        0.90,
    ),
    (
        "Bearer Credential",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*\b", re.IGNORECASE),
        0.85,
    ),
    (
        "Hardcoded Secret Assignment",
        re.compile(
            r'(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|private[_-]?key)'
            r'\s*["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-./+=]{10,})["\']'
        ),
        0.82,
    ),
]

_SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
    "x-amz-security-token",
}


def is_prohibited_ip(ip_str: str) -> Optional[str]:
    """Return a rejection reason if ip_str is non-public/prohibited, else None."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return f"Invalid IP address: {ip_str}"

    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj in _NAT64_WELL_KNOWN:
            # Unwrap RFC 6052 DNS64/NAT64 synthesized IPv6 and validate the underlying IPv4
            ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)

    if ip_obj.is_loopback:
        return f"Loopback address blocked ({ip_obj})"
    if ip_obj.is_private:
        return f"Private network address blocked ({ip_obj})"
    if ip_obj.is_link_local:
        return f"Link-local / metadata address blocked ({ip_obj})"
    if ip_obj.is_multicast:
        return f"Multicast address blocked ({ip_obj})"
    if ip_obj.is_reserved:
        return f"Reserved address blocked ({ip_obj})"
    if ip_obj.is_unspecified:
        return f"Unspecified address blocked ({ip_obj})"
    if isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in _CGNAT_NETWORK or ip_obj in _BENCHMARK_NETWORK
    ):
        return f"Carrier-grade / benchmark private range blocked ({ip_obj})"
    if not ip_obj.is_global:
        return f"Non-global address blocked ({ip_obj})"
    return None


def normalize_origin(url: str) -> str:
    """Return canonical lowercase scheme://netloc for origin allowlist checks."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}:{port}"


def _is_explicit_demo_origin(url: str, settings: Settings, allow_demo_origin: bool) -> bool:
    if not allow_demo_origin or not settings.demo_mode:
        return False
    candidate = normalize_origin(url)
    allowed = {normalize_origin(o) for o in settings.demo_allowed_origins}
    return candidate in allowed


def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    allow_loopback_demo: bool = False,
    resolver: Optional[Callable[..., List[Any]]] = None,
) -> List[str]:
    """Resolve hostname via DNS and validate every returned IP address."""
    if not hostname:
        raise SSRFBlockedError("Target URL must contain a valid hostname.")

    lower_host = hostname.lower().rstrip(".")
    if lower_host in _PROHIBITED_HOSTNAMES or lower_host.endswith(".internal"):
        raise SSRFBlockedError(f"Prohibited internal or metadata hostname: {hostname}")

    if not allow_loopback_demo and (lower_host == "localhost" or lower_host.endswith(".local")):
        raise SSRFBlockedError(f"Local hostname blocked by SSRF policy: {hostname}")

    resolve_fn = resolver or socket.getaddrinfo
    try:
        addr_infos = resolve_fn(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

    resolved_ips: List[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        # Strip IPv6 zone index if present
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for hostname '{hostname}'.")

    if not allow_loopback_demo:
        for ip_str in resolved_ips:
            reason = is_prohibited_ip(ip_str)
            if reason:
                raise SSRFBlockedError(f"SSRF protection blocked '{hostname}' -> {reason}")
    else:
        # Even in demo mode, never allow link-local metadata (169.254.x.x) or non-loopback private nets
        for ip_str in resolved_ips:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                raise SSRFBlockedError(
                    f"SSRF protection blocked prohibited IP '{ip_str}' even in demo mode."
                )

    # Prefer native IPv4 over IPv6/NAT64 when both are validated
    resolved_ips.sort(key=lambda s: 0 if ":" not in s else 1)
    return resolved_ips


def validate_target_url(
    url: str,
    *,
    settings: Optional[Settings] = None,
    allow_demo_origin: bool = False,
    resolver: Optional[Callable[..., List[Any]]] = None,
) -> Tuple[str, List[str]]:
    """Validate URL syntax, scheme, host, and resolved IPs against SSRF rules.

    Returns (normalized_url, validated_ips).
    """
    cfg = settings or get_settings()
    raw = (url or "").strip()
    if not raw or len(raw) > 2048:
        raise SecurityValidationError("URL is empty or exceeds maximum length (2048).")

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFBlockedError(f"Unsupported URL scheme '{parsed.scheme}'. Only http/https allowed.")

    if parsed.username or parsed.password:
        raise SecurityValidationError("Embedded credentials in URLs are prohibited.")

    if not parsed.hostname:
        raise SecurityValidationError("URL must include a hostname.")

    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if port < 1 or port > 65535:
        raise SecurityValidationError(f"Invalid port in URL: {port}")

    is_demo = _is_explicit_demo_origin(raw, cfg, allow_demo_origin)
    resolved_ips = resolve_and_validate_host(
        parsed.hostname,
        port,
        allow_loopback_demo=is_demo,
        resolver=resolver,
    )
    return raw, resolved_ips


def validate_http_method(method: str) -> str:
    upper = (method or "").strip().upper()
    if upper not in _SAFE_HTTP_METHODS:
        raise SecurityValidationError(f"HTTP method '{method}' is not permitted.")
    return upper


class SSRFSafeNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connection-time SSRF & DNS rebinding defense.

    Resolves DNS immediately prior to opening the TCP socket, verifies all resolved
    IPs are permitted, and connects directly to the validated IP address.
    """

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        allow_demo_origin: bool = False,
        allowed_demo_origins: Optional[Sequence[str]] = None,
        inner_backend: Optional[httpcore.AsyncNetworkBackend] = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._allow_demo_origin = allow_demo_origin
        self._allowed_demo_origins = {
            normalize_origin(o) for o in (allowed_demo_origins or self._settings.demo_allowed_origins)
        }
        self._inner = inner_backend or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Sequence[Any]] = None,
    ) -> httpcore.AsyncNetworkStream:
        scheme = "https" if port == 443 else "http"
        origin_http = f"http://{host.lower()}:{port}"
        origin_https = f"https://{host.lower()}:{port}"
        is_demo = self._allow_demo_origin and self._settings.demo_mode and (
            origin_http in self._allowed_demo_origins
            or origin_https in self._allowed_demo_origins
            or any(o.endswith(f"://{host.lower()}:{port}") for o in self._allowed_demo_origins)
        )
        # Perform synchronous DNS lookup in worker thread right before TCP connect
        loop = asyncio.get_running_loop()
        validated_ips = await loop.run_in_executor(
            None,
            lambda: resolve_and_validate_host(host, port, allow_loopback_demo=is_demo),
        )
        pinned_ip = validated_ips[0]
        return await self._inner.connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: Optional[float] = None,
        socket_options: Optional[Sequence[Any]] = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain socket connections are blocked by security policy.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def build_ssrf_safe_async_client(
    *,
    timeout_seconds: float = 5.0,
    allow_demo_origin: bool = False,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> httpx.AsyncClient:
    """Create an httpx.AsyncClient configured with SSRF-safe connection validation and no auto-redirects."""
    if transport is None:
        backend = SSRFSafeNetworkBackend(settings=settings, allow_demo_origin=allow_demo_origin)
        pool = httpcore.AsyncConnectionPool(network_backend=backend)
        transport = _PoolTransport(pool)
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
    )


class _PoolTransport(httpx.AsyncBaseTransport):
    """Lightweight httpx transport wrapping an httpcore.AsyncConnectionPool."""

    def __init__(self, pool: httpcore.AsyncConnectionPool) -> None:
        self._pool = pool

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        resp = await self._pool.handle_async_request(req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_CoreAsyncResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class _CoreAsyncResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self):
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


async def request_with_validated_redirects(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    params: Optional[Dict[str, str]] = None,
    content: Optional[str] = None,
    max_redirects: int = 3,
    max_bytes: int = 1_048_576,
    allow_demo_origin: bool = False,
    settings: Optional[Settings] = None,
    resolver: Optional[Callable[..., List[Any]]] = None,
) -> Tuple[httpx.Response, bytes, bool]:
    """Execute an HTTP request, manually validating every redirect destination against SSRF rules.

    Returns (final_response, body_bytes, was_truncated).
    """
    cfg = settings or get_settings()
    current_url = url
    current_method = validate_http_method(method)
    current_params = params
    current_content = content

    for hop in range(max_redirects + 1):
        validate_target_url(
            current_url,
            settings=cfg,
            allow_demo_origin=allow_demo_origin,
            resolver=resolver,
        )
        async with client.stream(
            current_method,
            current_url,
            headers=headers,
            params=current_params,
            content=current_content,
        ) as resp:
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("location")
                if not location:
                    body = await _read_bounded(resp, max_bytes)
                    return resp, body[0], body[1]
                if hop >= max_redirects:
                    raise SSRFBlockedError(f"Exceeded maximum redirect limit ({max_redirects}).")
                next_url = urljoin(current_url, location)
                validate_target_url(
                    next_url,
                    settings=cfg,
                    allow_demo_origin=allow_demo_origin,
                    resolver=resolver,
                )
                current_url = next_url
                current_params = None
                if resp.status_code == 303 or (resp.status_code in {301, 302} and current_method == "POST"):
                    current_method = "GET"
                    current_content = None
                continue

            body_bytes, truncated = await _read_bounded(resp, max_bytes)
            return resp, body_bytes, truncated

    raise SSRFBlockedError(f"Exceeded maximum redirect limit ({max_redirects}).")


async def _read_bounded(resp: httpx.Response, max_bytes: int) -> Tuple[bytes, bool]:
    chunks: List[bytes] = []
    total = 0
    truncated = False
    async for chunk in resp.aiter_bytes():
        remaining = max_bytes - total
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


# ---------------------------------------------------------------------------
# Secret Detection & Redaction
# ---------------------------------------------------------------------------


def mask_secret_value(secret: str) -> str:
    """Produce a safe masked preview of a secret without exposing the full credential."""
    cleaned = secret.strip()
    if len(cleaned) <= 8:
        return "****"
    prefix = cleaned[:8] if cleaned.startswith(("sk_test_", "sk_live_")) else cleaned[:4]
    suffix = cleaned[-4:]
    return f"{prefix}****{suffix}"


def detect_secrets(text: str, location: str = "response_body") -> List[SecretDetection]:
    """Scan text for potential secret/credential disclosures."""
    if not text:
        return []
    findings: List[SecretDetection] = []
    seen_spans: set[Tuple[str, str]] = set()
    for name, pattern, confidence in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw_val = match.group(1) if match.lastindex else match.group(0)
            masked = mask_secret_value(raw_val)
            dedup_key = (name, masked)
            if dedup_key in seen_spans:
                continue
            seen_spans.add(dedup_key)
            findings.append(
                SecretDetection(
                    pattern_name=name,
                    location=location,
                    masked_preview=masked,
                    confidence=confidence,
                )
            )
    return findings


def redact_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Redact all detected secret patterns and any explicitly supplied credentials from text."""
    if not text:
        return text
    redacted = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED_CREDENTIAL]")

    for name, pattern, _ in _SECRET_PATTERNS:
        if name == "Hardcoded Secret Assignment":
            redacted = pattern.sub(
                lambda m: m.group(0).replace(m.group(1), "[REDACTED_SECRET]"),
                redacted,
            )
        elif name == "Bearer Credential":
            redacted = pattern.sub("Bearer [REDACTED_TOKEN]", redacted)
        else:
            redacted = pattern.sub(lambda m: f"[REDACTED:{mask_secret_value(m.group(0))}]", redacted)
    return redacted


def redact_headers(headers: Mapping[str, str], extra_secrets: Sequence[str] = ()) -> Dict[str, str]:
    """Redact sensitive HTTP headers and secret patterns in header values."""
    result: Dict[str, str] = {}
    for key, val in headers.items():
        if key.lower() in _SENSITIVE_HEADER_NAMES:
            result[key] = "[REDACTED_HEADER]"
        else:
            result[key] = redact_secrets(val, extra_secrets=extra_secrets)
    return result


def sanitize_auth_config(auth_config: Optional[AuthConfig]) -> Dict[str, Any]:
    """Return a credential-safe summary of AuthConfig suitable for DB persistence."""
    if auth_config is None or auth_config.auth_type == AuthType.NONE:
        return {"auth_type": "none", "configured": False}
    preview = mask_secret_value(auth_config.token) if auth_config.token else "none"
    return {
        "auth_type": auth_config.auth_type.value,
        "header_name": auth_config.header_name,
        "configured": bool(auth_config.token),
        "token_preview": preview,
    }


def sanitize_filename(filename: str) -> str:
    """Prevent path traversal and unsafe characters in downloadable artifact filenames."""
    base = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    if not cleaned:
        return "artifact.txt"
    return cleaned[:120]


class SlidingWindowRateLimiter:
    """In-memory per-key sliding window rate limiter for audit creation endpoints."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, key: str) -> Tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        async with self._lock:
            bucket = self._buckets[key]
            cutoff = now - self.window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                wait_sec = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, wait_sec
            bucket.append(now)
            return True, 0
