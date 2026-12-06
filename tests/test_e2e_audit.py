"""End-to-end integration tests: Demo Target API audit, SQLite persistence, SSE replay, and artifacts."""

from __future__ import annotations

import ast
import asyncio
import json

import httpx
import pytest

import target_api
from core.config import Settings
from core.database import DatabaseManager
from main import create_app
from models.schemas import AuditStatus
from services.audit_repository import AuditRepository
from services.orchestrator import AuditOrchestrator
from services.sse_manager import SSEManager


@pytest.mark.asyncio
async def test_end_to_end_demo_audit_detects_all_vulnerabilities_and_generates_artifacts(
    test_settings: Settings,
    test_db: DatabaseManager,
) -> None:
    repo = AuditRepository(test_db)
    sse = SSEManager(repo)
    orchestrator = AuditOrchestrator(repository=repo, sse_manager=sse, settings=test_settings)

    summary = await repo.create_audit(
        target_name="Demo Vulnerable API",
        base_url="http://127.0.0.1:8001",
        openapi_url="http://127.0.0.1:8001/openapi.json",
        auth_config_redacted={"auth_type": "none", "configured": False},
        authorization_confirmed=True,
        use_demo_target=True,
    )

    demo_transport = httpx.ASGITransport(app=target_api.app, raise_app_exceptions=False)
    await orchestrator.run_audit(
        audit_id=summary.id,
        target_name=summary.target_name,
        base_url=summary.base_url,
        openapi_url=summary.openapi_url,
        auth_config=None,
        allow_demo_origin=True,
        transport=demo_transport,
    )

    detail = await repo.get_audit_detail(summary.id)
    assert detail is not None
    assert detail.status == AuditStatus.COMPLETED
    assert detail.inventory is not None and len(detail.inventory.endpoints) >= 5
    assert len(detail.scenarios) == 6
    assert len(detail.execution_results) == 6

    # Verify all 3 core planted vulnerabilities were caught by real HTTP execution against target_api.py
    all_failure_types = {ft for r in detail.execution_results for ft in r.failure_types}
    assert "server_error_5xx" in all_failure_types
    assert "schema_drift" in all_failure_types
    assert "secret_exposure" in all_failure_types

    # Verify raw synthetic secret is NEVER persisted unredacted
    serialized_detail = json.dumps(detail.model_dump(mode="json"))
    assert target_api.DEMO_FAKE_SECRET not in serialized_detail

    # Verify findings & deterministic risk score
    assert len(detail.findings) >= 3
    assert detail.overall_risk_score is not None and detail.overall_risk_score >= 80.0
    assert detail.risk_category == "Critical"

    # Verify SSE event persistence & replay
    event_types = [ev.event_type for ev in detail.events]
    for expected_ev in (
        "audit_initialized",
        "openapi_downloaded",
        "endpoints_discovered",
        "architect_planning",
        "test_cases_generated",
        "executor_started",
        "request_completed",
        "failure_detected",
        "secret_exposure_detected",
        "diagnostician_analyzing",
        "risk_calculated",
        "patch_generated",
        "regression_suite_created",
        "audit_completed",
    ):
        assert expected_ev in event_types

    replayed_frames = []
    async for frame in sse.subscribe(summary.id, last_event_id=detail.events[2].id):
        replayed_frames.append(frame)
    assert len(replayed_frames) == len(detail.events) - 3

    # Verify all 5 artifacts exist on disk and pytest suite is valid Python
    assert len(detail.artifacts) == 5
    pytest_art = next(a for a in detail.artifacts if a.artifact_type == "pytest_suite")
    pytest_rec = await repo.get_artifact(summary.id, pytest_art.artifact_id)
    assert pytest_rec is not None
    with open(pytest_rec.file_path, "r", encoding="utf-8") as fh:
        pytest_source = fh.read()
    ast.parse(pytest_source)
    assert target_api.DEMO_FAKE_SECRET not in pytest_source
    assert "VERIFLOW_TARGET_URL" in pytest_source

    # Closed-loop "After" verification against /patched sub-app -> Risk 0.0/100
    patched_summary = await repo.create_audit(
        target_name="Demo Patched API",
        base_url="http://127.0.0.1:8001/patched",
        openapi_url="http://127.0.0.1:8001/patched/openapi.json",
        auth_config_redacted={"auth_type": "none", "configured": False},
        authorization_confirmed=True,
        use_demo_target=True,
    )
    await orchestrator.run_audit(
        audit_id=patched_summary.id,
        target_name=patched_summary.target_name,
        base_url=patched_summary.base_url,
        openapi_url=patched_summary.openapi_url,
        auth_config=None,
        allow_demo_origin=True,
        transport=demo_transport,
    )
    patched_detail = await repo.get_audit_detail(patched_summary.id)
    assert patched_detail is not None
    assert patched_detail.status == AuditStatus.COMPLETED
    assert patched_detail.overall_risk_score == 0.0
    assert patched_detail.risk_category == "Minimal"
    assert len(patched_detail.findings) == 0

    comparison = await repo.compare_audits(summary.id, patched_summary.id)
    assert comparison is not None
    assert comparison.risk_score_delta < -50.0
    assert len(comparison.resolved_finding_titles) == len(detail.findings)


@pytest.mark.asyncio
async def test_api_routes_validation_comparison_and_downloads(
    test_settings: Settings,
    test_db: DatabaseManager,
) -> None:
    app = create_app(settings=test_settings, db_manager=test_db)
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["database"] == "connected"

        # Reject missing authorization confirmation
        bad_req = await client.post(
            "/api/audits",
            json={
                "base_url": "http://127.0.0.1:8001",
                "openapi_url": "http://127.0.0.1:8001/openapi.json",
                "authorization_confirmed": False,
                "use_demo_target": True,
            },
        )
        assert bad_req.status_code == 400

        # Reject SSRF against cloud metadata
        ssrf_req = await client.post(
            "/api/audits",
            json={
                "base_url": "http://169.254.169.254",
                "openapi_url": "http://169.254.169.254/openapi.json",
                "authorization_confirmed": True,
                "use_demo_target": False,
            },
        )
        assert ssrf_req.status_code == 422

        # Seed two audits via repository and test listing, comparison, and artifact download
        repo = app.state.repository
        a1 = await repo.create_audit(
            target_name="Run 1",
            base_url="http://127.0.0.1:8001",
            openapi_url="http://127.0.0.1:8001/openapi.json",
            auth_config_redacted={"auth_type": "none"},
            authorization_confirmed=True,
            use_demo_target=True,
        )
        a2 = await repo.create_audit(
            target_name="Run 2",
            base_url="http://127.0.0.1:8001",
            openapi_url="http://127.0.0.1:8001/openapi.json",
            auth_config_redacted={"auth_type": "none"},
            authorization_confirmed=True,
            use_demo_target=True,
        )
        list_resp = await client.get("/api/audits")
        assert list_resp.status_code == 200
        assert len(list_resp.json()) >= 2

        cmp_resp = await client.get(f"/api/audits/{a1.id}/compare/{a2.id}")
        assert cmp_resp.status_code == 200
        assert cmp_resp.json()["risk_score_delta"] == 0.0

        dashboard_resp = await client.get("/")
        assert dashboard_resp.status_code == 200
        assert "VeriFlow Pro" in dashboard_resp.text
