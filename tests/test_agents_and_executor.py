"""Tests for Architect Agent, Executor Agent (retries, timeouts, drift, secrets), and Diagnostician Agent."""

from __future__ import annotations

import json

import httpx
import pytest

import target_api
from agents.architect_agent import ArchitectAgent, _validate_and_sanitize_plan
from agents.diagnostician_agent import DiagnosticianAgent
from agents.executor_agent import ExecutorAgent
from core.config import Settings
from models.schemas import (
    ArchitectPlan,
    AuthConfig,
    AuthType,
    ScenarioCategory,
    TestScenario,
)
from services.openapi_service import parse_openapi_spec
from tests.conftest import fake_public_dns_resolver


@pytest.mark.asyncio
async def test_architect_generates_six_diverse_scenarios(test_settings: Settings) -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())
    architect = ArchitectAgent(test_settings)
    plan, mode = await architect.plan(inventory, auth_configured=False)

    assert mode == "deterministic-fallback"
    assert len(plan.scenarios) == 6
    assert {s.category for s in plan.scenarios} == set(ScenarioCategory)


def test_architect_rejects_out_of_scope_paths() -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())
    bad_scenarios = []
    for i, cat in enumerate(ScenarioCategory):
        bad_scenarios.append(
            TestScenario(
                scenario_id=f"sc_{i}",
                name=f"Scenario {i}",
                category=cat,
                target_endpoint_key="GET /evil",
                method="GET",
                path="/etc/passwd" if i == 0 else "/health",
                rationale="Test rationale here for validation.",
                expected_status_codes=[200],
                expected_behavior="Returns 200",
            )
        )
    bad_plan = ArchitectPlan(strategy_summary="Invalid path test strategy", scenarios=bad_scenarios)
    with pytest.raises(ValueError):
        _validate_and_sanitize_plan(bad_plan, inventory)


@pytest.mark.asyncio
async def test_executor_retries_429_and_503_with_bounded_backoff(test_settings: Settings) -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())
    attempts = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0.05"}, json={"detail": "rate limited"})
        if attempts["count"] == 2:
            return httpx.Response(503, headers={"Retry-After": "0.05"}, json={"detail": "unavailable"})
        return httpx.Response(
            200,
            json={"order_id": 101, "status": "confirmed", "amount_usd": 10.0, "currency": "USD"},
        )

    scenario = TestScenario(
        scenario_id="sc_retry",
        name="Retry Test",
        category=ScenarioCategory.HAPPY_PATH,
        target_endpoint_key="GET /api/v1/orders/{order_id}",
        method="GET",
        path="/api/v1/orders/101",
        rationale="Verify bounded backoff retries on 429 and 503.",
        expected_status_codes=[200],
        expected_behavior="Recovers to 200 OK after retries.",
    )
    executor = ExecutorAgent(test_settings)
    results = await executor.execute_scenarios(
        base_url="https://api.example.com",
        inventory=inventory,
        scenarios=[scenario],
        transport=httpx.MockTransport(handler),
        resolver=fake_public_dns_resolver,
        max_retries=2,
    )
    assert len(results) == 1
    assert results[0].retries == 2
    assert results[0].status_code == 200
    assert results[0].passed is True


@pytest.mark.asyncio
async def test_executor_handles_timeout_gracefully(test_settings: Settings) -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated 5s timeout", request=request)

    scenario = TestScenario(
        scenario_id="sc_timeout",
        name="Timeout Test",
        category=ScenarioCategory.BOUNDARY,
        target_endpoint_key="GET /api/v1/orders/{order_id}",
        method="GET",
        path="/api/v1/orders/101",
        rationale="Verify timeout error handling.",
        expected_status_codes=[200],
        expected_behavior="Times out gracefully.",
    )
    executor = ExecutorAgent(test_settings)
    results = await executor.execute_scenarios(
        base_url="https://api.example.com",
        inventory=inventory,
        scenarios=[scenario],
        transport=httpx.MockTransport(timeout_handler),
        resolver=fake_public_dns_resolver,
    )
    assert results[0].passed is False
    assert results[0].status_code is None
    assert "network_or_timeout_error" in results[0].failure_types


@pytest.mark.asyncio
async def test_executor_redacts_auth_credentials_and_secrets(test_settings: Settings) -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer top_secret_user_token_xyz"
        return httpx.Response(
            200,
            json={"leaked": "sk_test_DEMO_ONLY_123456"},
        )

    scenario = TestScenario(
        scenario_id="sc_sec",
        name="Secret Redaction Test",
        category=ScenarioCategory.SECURITY,
        target_endpoint_key="GET /api/v1/config/debug",
        method="GET",
        path="/api/v1/config/debug",
        include_auth=True,
        rationale="Verify secret exposure detection and credential redaction.",
        expected_status_codes=[401, 403],
        expected_behavior="Should not leak secret.",
    )
    executor = ExecutorAgent(test_settings)
    results = await executor.execute_scenarios(
        base_url="https://api.example.com",
        inventory=inventory,
        scenarios=[scenario],
        auth_config=AuthConfig(auth_type=AuthType.BEARER, token="top_secret_user_token_xyz"),
        transport=httpx.MockTransport(handler),
        resolver=fake_public_dns_resolver,
    )
    res = results[0]
    assert "top_secret_user_token_xyz" not in json.dumps(res.model_dump(mode="json"))
    assert "sk_test_DEMO_ONLY_123456" not in res.response_body_redacted
    assert "secret_exposure" in res.failure_types


@pytest.mark.asyncio
async def test_diagnostician_does_not_invent_findings_on_all_passing(test_settings: Settings) -> None:
    inventory = parse_openapi_spec(target_api.app.openapi())
    architect = ArchitectAgent(test_settings)
    plan, _ = await architect.plan(inventory)

    def passing_handler(request: httpx.Request) -> httpx.Response:
        if "/orders/" in request.url.path:
            return httpx.Response(200, json={"order_id": 101, "status": "ok", "amount_usd": 10.0, "currency": "USD"})
        if "/users/" in request.url.path:
            return httpx.Response(200, json={"user_id": 42, "username": "alex", "tier": "pro", "active": True})
        if "/analytics/ratio" in request.url.path:
            return httpx.Response(422, json={"detail": "count must be > 0"})
        if "/payments/authorize" in request.url.path:
            return httpx.Response(401, json={"detail": "Unauthorized"})
        return httpx.Response(403, json={"detail": "Forbidden"})

    executor = ExecutorAgent(test_settings)
    results = await executor.execute_scenarios(
        base_url="https://api.example.com",
        inventory=inventory,
        scenarios=plan.scenarios,
        transport=httpx.MockTransport(passing_handler),
        resolver=fake_public_dns_resolver,
    )
    assert all(r.passed for r in results)

    diagnostician = DiagnosticianAgent(test_settings)
    findings, _notes, _mode = await diagnostician.diagnose(
        inventory=inventory,
        scenarios=plan.scenarios,
        execution_results=results,
    )
    assert findings == []


@pytest.mark.asyncio
async def test_architect_and_diagnostician_live_gemini_path_and_anti_hallucination(
    test_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify the Gemini SDK invocation path & anti-hallucination filtering when GEMINI_API_KEY is set."""
    from types import SimpleNamespace
    from agents import architect_agent, diagnostician_agent
    from agents.architect_agent import build_deterministic_plan
    from models.schemas import DiagnosticFindingInput, DiagnosticianReport, Severity

    inventory = parse_openapi_spec(target_api.app.openapi())
    gemini_settings = test_settings.model_copy(update={"gemini_api_key": "test-fake-key-for-mock-sdk"})
    sample_plan = build_deterministic_plan(inventory)

    class _FakeAsyncModels:
        def __init__(self, payload_obj):
            self._payload = payload_obj

        async def generate_content(self, **_kwargs):
            return SimpleNamespace(parsed=self._payload, text=self._payload.model_dump_json())

    class _FakeGenAIClientArchitect:
        def __init__(self, api_key: str):
            self.aio = SimpleNamespace(models=_FakeAsyncModels(sample_plan))

    monkeypatch.setattr(architect_agent.genai, "Client", _FakeGenAIClientArchitect)
    architect = ArchitectAgent(gemini_settings)
    plan, arch_mode = await architect.plan(inventory)
    assert arch_mode == "gemini-2.5-flash"
    assert len(plan.scenarios) == 6

    # Execute against real target_api.app via ASGITransport
    executor = ExecutorAgent(gemini_settings)
    results = await executor.execute_scenarios(
        base_url="http://127.0.0.1:8001",
        inventory=inventory,
        scenarios=plan.scenarios,
        allow_demo_origin=True,
        transport=httpx.ASGITransport(app=target_api.app, raise_app_exceptions=False),
    )

    # Return 1 valid finding + 1 hallucinated scenario_id to verify anti-hallucination filtering
    fake_report = DiagnosticianReport(
        executive_notes="LLM diagnosis summary for confirmed anomalies.",
        findings=[
            DiagnosticFindingInput(
                scenario_id="sc_06_security",
                title="Confirmed Secret Leak",
                severity=Severity.CRITICAL,
                category="secret_exposure",
                confirmed_evidence="HTTP 200 leaked sk_test_****3456 on /api/v1/config/debug",
                inferred_root_cause="Debug endpoint returns secret unauthenticated.",
                explanation="Remove secret and require auth.",
                vulnerable_pattern="return {'key': secret}",
                suggested_patch="return {'configured': True}",
                confidence=0.98,
            ),
            DiagnosticFindingInput(
                scenario_id="sc_hallucinated_999",
                title="Invented Bug",
                severity=Severity.CRITICAL,
                category="fake",
                confirmed_evidence="Invented evidence not in execution",
                inferred_root_cause="Invented root cause",
                explanation="Should be filtered out",
                vulnerable_pattern="def fake_pattern(): pass",
                suggested_patch="def real_patch(): pass",
                confidence=0.9,
            ),
        ],
    )

    class _FakeGenAIClientDiag:
        def __init__(self, api_key: str):
            self.aio = SimpleNamespace(models=_FakeAsyncModels(fake_report))

    monkeypatch.setattr(diagnostician_agent.genai, "Client", _FakeGenAIClientDiag)
    diagnostician = DiagnosticianAgent(gemini_settings)
    findings, _notes, diag_mode = await diagnostician.diagnose(
        inventory=inventory,
        scenarios=plan.scenarios,
        execution_results=results,
    )
    assert diag_mode == "gemini-2.5-flash"
    assert all(f.scenario_id != "sc_hallucinated_999" for f in findings)
    assert any(f.scenario_id == "sc_06_security" for f in findings)
    assert len(findings) >= 3
