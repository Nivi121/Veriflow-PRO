"""Autonomous multi-agent audit orchestrator: DISCOVER -> PLAN -> EXECUTE -> DIAGNOSE -> RECOMMEND -> VERIFY."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, Optional

import httpx

from agents.architect_agent import ArchitectAgent
from agents.diagnostician_agent import DiagnosticianAgent
from agents.executor_agent import ExecutorAgent
from core.config import Settings, get_settings
from core.exceptions import VeriFlowError
from models.schemas import (
    AuditStatus,
    AuthConfig,
    ExecutionResult,
    PipelineStage,
)
from services.artifact_service import ArtifactService
from services.audit_repository import AuditRepository
from services.openapi_service import fetch_and_parse_openapi
from services.risk_engine import calculate_risk_assessment
from services.sse_manager import SSEManager

logger = logging.getLogger(__name__)


class AuditOrchestrator:
    """Coordinates background execution of the 3-agent audit pipeline with concurrency limits."""

    def __init__(
        self,
        *,
        repository: AuditRepository,
        sse_manager: SSEManager,
        settings: Optional[Settings] = None,
    ) -> None:
        self._repo = repository
        self._sse = sse_manager
        self._settings = settings or get_settings()
        self._concurrency_sem = asyncio.Semaphore(self._settings.max_concurrent_audits)
        self._tasks: Dict[str, asyncio.Task[None]] = {}
        self._architect = ArchitectAgent(settings)
        self._executor = ExecutorAgent(self._settings)
        self._diagnostician = DiagnosticianAgent(settings)
        self._artifacts = ArtifactService(self._repo, self._settings)

    def active_audit_count(self) -> int:
        return sum(1 for t in self._tasks.values() if not t.done())

    def start_audit_background(
        self,
        *,
        audit_id: str,
        target_name: str,
        base_url: str,
        openapi_url: str,
        auth_config: Optional[AuthConfig],
        allow_demo_origin: bool,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> asyncio.Task[None]:
        task = asyncio.create_task(
            self.run_audit(
                audit_id=audit_id,
                target_name=target_name,
                base_url=base_url,
                openapi_url=openapi_url,
                auth_config=auth_config,
                allow_demo_origin=allow_demo_origin,
                transport=transport,
            ),
            name=f"veriflow-audit-{audit_id}",
        )
        self._tasks[audit_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(audit_id, None))
        return task

    async def cancel_audit(self, audit_id: str) -> bool:
        task = self._tasks.get(audit_id)
        if task is None or task.done():
            return False
        task.cancel()
        return True

    async def run_audit(
        self,
        *,
        audit_id: str,
        target_name: str,
        base_url: str,
        openapi_url: str,
        auth_config: Optional[AuthConfig],
        allow_demo_origin: bool,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        async with self._concurrency_sem:
            try:
                await self._repo.update_audit_state(
                    audit_id,
                    status=AuditStatus.RUNNING,
                    current_stage=PipelineStage.DISCOVER.value,
                    started_at=datetime.now(timezone.utc),
                )
                await self._sse.emit(
                    audit_id,
                    event_type="audit_initialized",
                    stage=PipelineStage.DISCOVER.value,
                    message=f"Audit initialized for '{target_name}' ({base_url}).",
                    payload={"base_url": base_url, "openapi_url": openapi_url},
                )

                # 1. DISCOVER — OpenAPI Ingestion
                inventory = await fetch_and_parse_openapi(
                    openapi_url,
                    allow_demo_origin=allow_demo_origin,
                    settings=self._settings,
                    transport=transport,
                )
                await self._repo.save_inventory(audit_id, inventory)
                await self._sse.emit(
                    audit_id,
                    event_type="openapi_downloaded",
                    stage=PipelineStage.DISCOVER.value,
                    message=f"Downloaded OpenAPI {inventory.spec_version} specification: {inventory.title} ({inventory.api_version}).",
                    payload={"title": inventory.title, "api_version": inventory.api_version, "spec_hash": inventory.spec_hash},
                )
                await self._sse.emit(
                    audit_id,
                    event_type="endpoints_discovered",
                    stage=PipelineStage.DISCOVER.value,
                    message=f"Discovered {len(inventory.endpoints)} API endpoint(s) and {len(inventory.security_schemes)} security scheme(s).",
                    payload={"endpoint_count": len(inventory.endpoints)},
                )

                # 2. PLAN — Architect Agent
                await self._repo.update_audit_state(audit_id, current_stage=PipelineStage.PLAN.value)
                await self._sse.emit(
                    audit_id,
                    event_type="architect_planning",
                    stage=PipelineStage.PLAN.value,
                    message="Architect Agent analyzing OpenAPI schemas and designing 6 test scenarios...",
                )
                auth_configured = bool(auth_config and auth_config.token)
                plan, architect_mode = await self._architect.plan(
                    inventory, auth_configured=auth_configured
                )
                await self._repo.save_scenarios(audit_id, plan.scenarios)
                await self._repo.update_audit_state(
                    audit_id,
                    architect_mode=architect_mode,
                    strategy_summary=plan.strategy_summary,
                )
                await self._sse.emit(
                    audit_id,
                    event_type="test_cases_generated",
                    stage=PipelineStage.PLAN.value,
                    message=f"Architect Agent ({architect_mode}) generated 6 diverse test scenarios.",
                    payload={
                        "architect_mode": architect_mode,
                        "scenario_count": len(plan.scenarios),
                        "categories": [s.category.value for s in plan.scenarios],
                    },
                )

                # 3. EXECUTE — Executor Agent
                await self._repo.update_audit_state(audit_id, current_stage=PipelineStage.EXECUTE.value)
                await self._sse.emit(
                    audit_id,
                    event_type="executor_started",
                    stage=PipelineStage.EXECUTE.value,
                    message=f"Executor Agent running {len(plan.scenarios)} HTTP scenarios (concurrency=3, timeout=5s)...",
                )

                async def _on_execution_result(res: ExecutionResult) -> None:
                    await self._repo.save_execution_result(audit_id, res)
                    await self._sse.emit(
                        audit_id,
                        event_type="request_completed",
                        stage=PipelineStage.EXECUTE.value,
                        message=f"{res.method} {res.path} -> HTTP {res.status_code or 'ERR'} ({res.latency_ms:.1f}ms)",
                        payload={
                            "scenario_id": res.scenario_id,
                            "status_code": res.status_code,
                            "latency_ms": res.latency_ms,
                            "passed": res.passed,
                        },
                    )
                    if not res.passed:
                        await self._sse.emit(
                            audit_id,
                            event_type="failure_detected",
                            stage=PipelineStage.EXECUTE.value,
                            message=f"Anomaly detected on {res.method} {res.path}: {', '.join(res.failure_types)}",
                            payload={
                                "scenario_id": res.scenario_id,
                                "failure_types": res.failure_types,
                                "status_code": res.status_code,
                            },
                        )
                    if res.secret_detections:
                        await self._sse.emit(
                            audit_id,
                            event_type="secret_exposure_detected",
                            stage=PipelineStage.EXECUTE.value,
                            message=(
                                f"Secret exposure detected on {res.method} {res.path}: "
                                f"{', '.join(d.masked_preview for d in res.secret_detections)}"
                            ),
                            payload={
                                "scenario_id": res.scenario_id,
                                "patterns": [d.pattern_name for d in res.secret_detections],
                            },
                        )

                execution_results = await self._executor.execute_scenarios(
                    base_url=base_url,
                    inventory=inventory,
                    scenarios=plan.scenarios,
                    auth_config=auth_config,
                    allow_demo_origin=allow_demo_origin,
                    transport=transport,
                    on_result=_on_execution_result,
                )

                # 4. DIAGNOSE — Diagnostician Agent & Deterministic Risk Engine
                await self._repo.update_audit_state(audit_id, current_stage=PipelineStage.DIAGNOSE.value)
                await self._sse.emit(
                    audit_id,
                    event_type="diagnostician_analyzing",
                    stage=PipelineStage.DIAGNOSE.value,
                    message="Diagnostician Agent correlating execution evidence and identifying root causes...",
                )
                findings, executive_notes, diag_mode = await self._diagnostician.diagnose(
                    inventory=inventory,
                    scenarios=plan.scenarios,
                    execution_results=execution_results,
                )
                await self._repo.save_findings(audit_id, findings)
                await self._repo.update_audit_state(audit_id, diagnostician_mode=diag_mode)

                risk_assessment = calculate_risk_assessment(findings, execution_results)
                await self._repo.save_risk_assessment(audit_id, risk_assessment)
                await self._repo.update_audit_state(
                    audit_id,
                    overall_risk_score=risk_assessment.overall_score,
                    risk_category=risk_assessment.risk_category,
                )
                await self._sse.emit(
                    audit_id,
                    event_type="risk_calculated",
                    stage=PipelineStage.DIAGNOSE.value,
                    message=f"Deterministic Risk Engine scored audit at {risk_assessment.overall_score}/100 ({risk_assessment.risk_category}).",
                    payload={
                        "overall_score": risk_assessment.overall_score,
                        "risk_category": risk_assessment.risk_category,
                        "finding_count": len(findings),
                    },
                )

                # 5. RECOMMEND — Patches & cURL Reproductions
                await self._repo.update_audit_state(audit_id, current_stage=PipelineStage.RECOMMEND.value)
                await self._sse.emit(
                    audit_id,
                    event_type="patch_generated",
                    stage=PipelineStage.RECOMMEND.value,
                    message=f"Generated {len(findings)} advisory FastAPI remediation patch(es) and sanitized cURL reproduction(s).",
                    payload={"patch_count": len(findings)},
                )

                # 6. VERIFY — Pytest Regression Suite & Report Artifacts
                await self._repo.update_audit_state(audit_id, current_stage=PipelineStage.VERIFY.value)
                artifacts = await self._artifacts.generate_and_store_all(
                    audit_id=audit_id,
                    target_name=target_name,
                    base_url=base_url,
                    openapi_url=openapi_url,
                    inventory=inventory,
                    scenarios=plan.scenarios,
                    execution_results=execution_results,
                    findings=findings,
                    risk_assessment=risk_assessment,
                    executive_notes=executive_notes,
                    architect_mode=architect_mode,
                    diagnostician_mode=diag_mode,
                )
                await self._sse.emit(
                    audit_id,
                    event_type="regression_suite_created",
                    stage=PipelineStage.VERIFY.value,
                    message=f"Generated {len(artifacts)} engineering artifacts including pytest regression_suite.py.",
                    payload={"artifact_filenames": [a.filename for a in artifacts]},
                )

                await self._repo.update_audit_state(
                    audit_id,
                    status=AuditStatus.COMPLETED,
                    current_stage=PipelineStage.VERIFY.value,
                    completed_at=datetime.now(timezone.utc),
                )
                await self._sse.emit(
                    audit_id,
                    event_type="audit_completed",
                    stage=PipelineStage.VERIFY.value,
                    message=(
                        f"Audit completed: {len(findings)} finding(s), "
                        f"Risk {risk_assessment.overall_score}/100 ({risk_assessment.risk_category})."
                    ),
                    payload={
                        "overall_risk_score": risk_assessment.overall_score,
                        "risk_category": risk_assessment.risk_category,
                        "total_findings": len(findings),
                    },
                )
            except asyncio.CancelledError:
                await self._repo.update_audit_state(
                    audit_id,
                    status=AuditStatus.CANCELLED,
                    error_message="Audit cancelled by user.",
                    completed_at=datetime.now(timezone.utc),
                )
                await self._sse.emit(
                    audit_id,
                    event_type="audit_cancelled",
                    stage="CANCELLED",
                    message="Audit execution was cancelled.",
                )
                raise
            except VeriFlowError as exc:
                logger.warning("Audit %s failed with domain error: %s", audit_id, exc)
                await self._repo.update_audit_state(
                    audit_id,
                    status=AuditStatus.FAILED,
                    error_message=str(exc),
                    completed_at=datetime.now(timezone.utc),
                )
                await self._sse.emit(
                    audit_id,
                    event_type="audit_failed",
                    stage="FAILED",
                    message=f"Audit failed: {exc}",
                    payload={"error": str(exc)},
                )
            except Exception as exc:
                logger.exception("Audit %s failed with unexpected error", audit_id)
                await self._repo.update_audit_state(
                    audit_id,
                    status=AuditStatus.FAILED,
                    error_message=f"Unexpected error: {exc}",
                    completed_at=datetime.now(timezone.utc),
                )
                await self._sse.emit(
                    audit_id,
                    event_type="audit_failed",
                    stage="FAILED",
                    message=f"Audit failed unexpectedly: {exc}",
                    payload={"error": str(exc)},
                )
            finally:
                # Discard raw auth credentials from memory reference
                auth_config = None
