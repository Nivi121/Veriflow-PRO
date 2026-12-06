"""Agent 2 — Executor Agent: Asynchronous HTTP test execution, schema drift, and secret detection."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

import httpx

from core.config import Settings, get_settings
from core.exceptions import SSRFBlockedError
from core.security import (
    build_ssrf_safe_async_client,
    detect_secrets,
    redact_headers,
    redact_secrets,
    request_with_validated_redirects,
    validate_http_method,
)
from models.schemas import (
    AuthConfig,
    AuthType,
    EndpointSpec,
    ExecutionResult,
    OpenAPIInventory,
    ScenarioCategory,
    SchemaDriftIssue,
    SecretDetection,
    TestScenario,
)
from services.openapi_service import build_endpoint_url

logger = logging.getLogger(__name__)

_RETRYABLE_STATUS_CODES = {429, 503}


def _check_json_type(expected_type: Any, value: Any) -> bool:
    if isinstance(expected_type, list):
        return any(_check_json_type(t, value) for t in expected_type)
    if expected_type == "null":
        return value is None
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return True


def validate_response_against_schema(
    status_code: int,
    raw_body: str,
    response_schemas: Dict[str, Dict[str, Any]],
) -> List[SchemaDriftIssue]:
    """Compare actual JSON response against the declared OpenAPI response schema."""
    schema = response_schemas.get(str(status_code)) or response_schemas.get("default")
    if not schema:
        return []

    issues: List[SchemaDriftIssue] = []
    try:
        data = json.loads(raw_body)
    except json.JSONDecodeError:
        return [
            SchemaDriftIssue(
                status_code=status_code,
                issue_type="invalid_json",
                field_path="$",
                expected="Valid JSON response matching OpenAPI schema",
                actual="Non-JSON response body",
            )
        ]

    expected_type = schema.get("type")
    if expected_type and not _check_json_type(expected_type, data):
        issues.append(
            SchemaDriftIssue(
                status_code=status_code,
                issue_type="unexpected_structure",
                field_path="$",
                expected=expected_type,
                actual=type(data).__name__,
            )
        )
        return issues

    if isinstance(data, dict):
        required_fields = schema.get("required") or []
        properties = schema.get("properties") or {}
        for req_field in required_fields:
            if req_field not in data:
                issues.append(
                    SchemaDriftIssue(
                        status_code=status_code,
                        issue_type="missing_field",
                        field_path=f"$.{req_field}",
                        expected=f"Required field '{req_field}'",
                        actual="missing",
                    )
                )
        for prop_name, prop_schema in properties.items():
            if prop_name in data and isinstance(prop_schema, dict):
                prop_type = prop_schema.get("type")
                if prop_type and data[prop_name] is not None and not _check_json_type(prop_type, data[prop_name]):
                    issues.append(
                        SchemaDriftIssue(
                            status_code=status_code,
                            issue_type="type_mismatch",
                            field_path=f"$.{prop_name}",
                            expected=prop_type,
                            actual=type(data[prop_name]).__name__,
                        )
                    )

    return issues


def _compute_backoff_delay(attempt: int, retry_after_header: Optional[str]) -> float:
    """Bounded exponential backoff for 429/503 responses (capped at 2.0s)."""
    if retry_after_header:
        try:
            parsed = float(retry_after_header.strip())
            if 0.0 < parsed <= 2.0:
                return parsed
        except ValueError:
            pass
    return min(2.0, 0.4 * (2**attempt))


class ExecutorAgent:
    """Agent 2: Executes real async HTTP tests with concurrency limit, retries, drift & secret checks."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._settings = settings or get_settings()

    async def execute_scenarios(
        self,
        *,
        base_url: str,
        inventory: OpenAPIInventory,
        scenarios: List[TestScenario],
        auth_config: Optional[AuthConfig] = None,
        allow_demo_origin: bool = False,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        resolver: Optional[Callable[..., List[Any]]] = None,
        on_result: Optional[Callable[[ExecutionResult], Awaitable[None]]] = None,
        max_retries: int = 2,
    ) -> List[ExecutionResult]:
        semaphore = asyncio.Semaphore(self._settings.executor_concurrency)
        endpoint_map: Dict[str, EndpointSpec] = {ep.endpoint_key: ep for ep in inventory.endpoints}
        extra_secrets: List[str] = []
        if auth_config and auth_config.token:
            extra_secrets.append(auth_config.token)

        async with build_ssrf_safe_async_client(
            timeout_seconds=self._settings.http_request_timeout_seconds,
            allow_demo_origin=allow_demo_origin,
            settings=self._settings,
            transport=transport,
        ) as client:

            async def _run_one(sc: TestScenario) -> ExecutionResult:
                async with semaphore:
                    result = await self._execute_single(
                        client=client,
                        base_url=base_url,
                        scenario=sc,
                        endpoint=endpoint_map.get(sc.target_endpoint_key),
                        auth_config=auth_config,
                        extra_secrets=extra_secrets,
                        allow_demo_origin=allow_demo_origin,
                        resolver=resolver,
                        max_retries=max_retries,
                    )
                    if on_result is not None:
                        await on_result(result)
                    return result

            results = await asyncio.gather(*(_run_one(sc) for sc in scenarios))
        return list(results)

    async def _execute_single(
        self,
        *,
        client: httpx.AsyncClient,
        base_url: str,
        scenario: TestScenario,
        endpoint: Optional[EndpointSpec],
        auth_config: Optional[AuthConfig],
        extra_secrets: Sequence[str],
        allow_demo_origin: bool,
        resolver: Optional[Callable[..., List[Any]]],
        max_retries: int,
    ) -> ExecutionResult:
        method = validate_http_method(scenario.method)
        target_url = build_endpoint_url(base_url, scenario.path)
        query_params = {kv.key: kv.value for kv in scenario.query_params}
        headers: Dict[str, str] = {kv.key: kv.value for kv in scenario.headers}
        headers.setdefault("User-Agent", "VeriFlowPro-Executor/1.0")

        if scenario.include_auth and auth_config and auth_config.auth_type != AuthType.NONE and auth_config.token:
            if auth_config.auth_type == AuthType.BEARER:
                headers[auth_config.header_name] = f"Bearer {auth_config.token}"
            elif auth_config.auth_type == AuthType.BASIC:
                headers[auth_config.header_name] = f"Basic {auth_config.token}"
            else:
                headers[auth_config.header_name] = auth_config.token

        if scenario.body_json is not None:
            headers.setdefault("Content-Type", "application/json")

        req_headers_redacted = redact_headers(headers, extra_secrets=extra_secrets)
        req_body_redacted = redact_secrets(scenario.body_json, extra_secrets=extra_secrets) if scenario.body_json else None

        retries = 0
        start = time.perf_counter()
        resp: Optional[httpx.Response] = None
        body_bytes = b""
        truncated = False
        error_msg: Optional[str] = None

        for attempt in range(max_retries + 1):
            try:
                resp, body_bytes, truncated = await request_with_validated_redirects(
                    client,
                    method,
                    target_url,
                    headers=headers,
                    params=query_params or None,
                    content=scenario.body_json,
                    max_redirects=self._settings.max_redirects,
                    max_bytes=self._settings.max_response_bytes,
                    allow_demo_origin=allow_demo_origin,
                    settings=self._settings,
                    resolver=resolver,
                )
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    delay = _compute_backoff_delay(attempt, resp.headers.get("retry-after"))
                    retries += 1
                    await asyncio.sleep(delay)
                    continue
                break
            except SSRFBlockedError as exc:
                error_msg = f"SSRF blocked: {exc}"
                break
            except httpx.TimeoutException:
                error_msg = f"Request timed out after {self._settings.http_request_timeout_seconds}s"
                break
            except httpx.HTTPError as exc:
                error_msg = f"HTTP execution error: {exc}"
                break

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        now = datetime.now(timezone.utc)

        if resp is None:
            return ExecutionResult(
                scenario_id=scenario.scenario_id,
                scenario_name=scenario.name,
                category=scenario.category,
                method=method,
                target_url=target_url,
                path=scenario.path,
                request_headers_redacted=req_headers_redacted,
                request_body_redacted=req_body_redacted,
                status_code=None,
                latency_ms=latency_ms,
                passed=False,
                failure_types=["network_or_timeout_error"],
                expected_status_codes=scenario.expected_status_codes,
                response_headers_redacted={},
                response_body_redacted="",
                response_truncated=False,
                schema_drift_issues=[],
                secret_detections=[],
                retries=retries,
                error_message=error_msg or "Unknown execution failure",
                executed_at=now,
            )

        raw_body = body_bytes.decode("utf-8", errors="replace")
        raw_headers = {k: v for k, v in resp.headers.items()}

        # Detect secrets BEFORE redaction
        secret_detections: List[SecretDetection] = detect_secrets(raw_body, location="response_body")
        for h_name, h_val in raw_headers.items():
            secret_detections.extend(detect_secrets(h_val, location=f"response_header:{h_name}"))

        # Redact sensitive info before persisting/returning
        redacted_body = redact_secrets(raw_body, extra_secrets=extra_secrets)
        redacted_headers = redact_headers(raw_headers, extra_secrets=extra_secrets)

        # Schema drift check (for 2xx JSON responses when OpenAPI declares a response schema)
        schema_drift_issues: List[SchemaDriftIssue] = []
        if endpoint and 200 <= resp.status_code < 300 and endpoint.response_schemas:
            schema_drift_issues = validate_response_against_schema(
                resp.status_code, raw_body, endpoint.response_schemas
            )

        failure_types: List[str] = []
        if resp.status_code >= 500:
            failure_types.append("server_error_5xx")
        if resp.status_code not in scenario.expected_status_codes:
            failure_types.append("unexpected_status_code")
        if schema_drift_issues:
            failure_types.append("schema_drift")
        if secret_detections:
            failure_types.append("secret_exposure")
        if (
            scenario.category == ScenarioCategory.AUTHENTICATION
            and not scenario.include_auth
            and endpoint is not None
            and endpoint.requires_auth
            and resp.status_code < 400
        ):
            failure_types.append("auth_bypass")

        passed = len(failure_types) == 0

        return ExecutionResult(
            scenario_id=scenario.scenario_id,
            scenario_name=scenario.name,
            category=scenario.category,
            method=method,
            target_url=target_url,
            path=scenario.path,
            request_headers_redacted=req_headers_redacted,
            request_body_redacted=req_body_redacted,
            status_code=resp.status_code,
            latency_ms=latency_ms,
            passed=passed,
            failure_types=failure_types,
            expected_status_codes=scenario.expected_status_codes,
            response_headers_redacted=redacted_headers,
            response_body_redacted=redacted_body,
            response_truncated=truncated,
            schema_drift_issues=schema_drift_issues,
            secret_detections=secret_detections,
            retries=retries,
            error_message=None,
            executed_at=now,
        )
