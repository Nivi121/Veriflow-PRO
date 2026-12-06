"""Clean async repository layer abstracting SQLAlchemy persistence (SQLite / PostgreSQL)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, select

from core.database import DatabaseManager, get_db_manager
from models.db import (
    ArtifactRecord,
    AuditEventRecord,
    AuditRecord,
    ExecutionResultRecord,
    FindingRecord,
    OpenAPIInventoryRecord,
    RiskAssessmentRecord,
    TestScenarioRecord,
)
from models.schemas import (
    ArtifactSummary,
    AuditComparison,
    AuditDetail,
    AuditEvent,
    AuditStatus,
    AuditSummary,
    ExecutionResult,
    Finding,
    OpenAPIInventory,
    RiskAssessment,
    TestScenario,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditRepository:
    """Repository providing typed CRUD operations over audit lifecycle data."""

    def __init__(self, db_manager: Optional[DatabaseManager] = None) -> None:
        self._db = db_manager or get_db_manager()

    async def create_audit(
        self,
        *,
        target_name: str,
        base_url: str,
        openapi_url: str,
        auth_config_redacted: Dict[str, Any],
        authorization_confirmed: bool,
        use_demo_target: bool = False,
    ) -> AuditSummary:
        audit_id = f"aud_{uuid.uuid4().hex[:12]}"
        record = AuditRecord(
            id=audit_id,
            target_name=target_name,
            base_url=base_url,
            openapi_url=openapi_url,
            auth_config_redacted=auth_config_redacted,
            authorization_confirmed=authorization_confirmed,
            use_demo_target=use_demo_target,
            status=AuditStatus.PENDING.value,
            current_stage="DISCOVER",
            created_at=utcnow(),
        )
        async with self._db.session() as session:
            session.add(record)
            await session.commit()
            await session.refresh(record)
        return self._to_summary(record, 0, 0, 0)

    async def update_audit_state(
        self,
        audit_id: str,
        *,
        status: Optional[AuditStatus] = None,
        current_stage: Optional[str] = None,
        overall_risk_score: Optional[float] = None,
        risk_category: Optional[str] = None,
        architect_mode: Optional[str] = None,
        diagnostician_mode: Optional[str] = None,
        strategy_summary: Optional[str] = None,
        error_message: Optional[str] = None,
        started_at: Optional[datetime] = None,
        completed_at: Optional[datetime] = None,
    ) -> None:
        async with self._db.session() as session:
            record = await session.get(AuditRecord, audit_id)
            if record is None:
                return
            if status is not None:
                record.status = status.value
            if current_stage is not None:
                record.current_stage = current_stage
            if overall_risk_score is not None:
                record.overall_risk_score = overall_risk_score
            if risk_category is not None:
                record.risk_category = risk_category
            if architect_mode is not None:
                record.architect_mode = architect_mode
            if diagnostician_mode is not None:
                record.diagnostician_mode = diagnostician_mode
            if strategy_summary is not None:
                record.strategy_summary = strategy_summary
            if error_message is not None:
                record.error_message = error_message
            if started_at is not None:
                record.started_at = started_at
            if completed_at is not None:
                record.completed_at = completed_at
            await session.commit()

    async def save_inventory(self, audit_id: str, inventory: OpenAPIInventory) -> None:
        async with self._db.session() as session:
            existing = await session.scalar(
                select(OpenAPIInventoryRecord).where(OpenAPIInventoryRecord.audit_id == audit_id)
            )
            if existing:
                existing.title = inventory.title
                existing.api_version = inventory.api_version
                existing.spec_hash = inventory.spec_hash
                existing.inventory_json = inventory.model_dump(mode="json")
            else:
                session.add(
                    OpenAPIInventoryRecord(
                        audit_id=audit_id,
                        title=inventory.title,
                        api_version=inventory.api_version,
                        spec_hash=inventory.spec_hash,
                        inventory_json=inventory.model_dump(mode="json"),
                    )
                )
            await session.commit()

    async def save_scenarios(self, audit_id: str, scenarios: List[TestScenario]) -> None:
        async with self._db.session() as session:
            for sc in scenarios:
                session.add(
                    TestScenarioRecord(
                        audit_id=audit_id,
                        scenario_id=sc.scenario_id,
                        name=sc.name,
                        category=sc.category.value,
                        method=sc.method,
                        path=sc.path,
                        scenario_json=sc.model_dump(mode="json"),
                    )
                )
            await session.commit()

    async def save_execution_result(self, audit_id: str, result: ExecutionResult) -> None:
        async with self._db.session() as session:
            session.add(
                ExecutionResultRecord(
                    audit_id=audit_id,
                    scenario_id=result.scenario_id,
                    status_code=result.status_code,
                    latency_ms=result.latency_ms,
                    passed=result.passed,
                    result_json=result.model_dump(mode="json"),
                    executed_at=result.executed_at,
                )
            )
            await session.commit()

    async def save_findings(self, audit_id: str, findings: List[Finding]) -> None:
        async with self._db.session() as session:
            for finding in findings:
                session.add(
                    FindingRecord(
                        audit_id=audit_id,
                        finding_id=finding.finding_id,
                        scenario_id=finding.scenario_id,
                        severity=finding.severity.value,
                        finding_risk_score=finding.finding_risk_score,
                        finding_json=finding.model_dump(mode="json"),
                    )
                )
            await session.commit()

    async def save_risk_assessment(self, audit_id: str, assessment: RiskAssessment) -> None:
        async with self._db.session() as session:
            session.add(
                RiskAssessmentRecord(
                    audit_id=audit_id,
                    overall_score=assessment.overall_score,
                    risk_category=assessment.risk_category,
                    assessment_json=assessment.model_dump(mode="json"),
                )
            )
            await session.commit()

    async def append_event(
        self,
        audit_id: str,
        *,
        event_type: str,
        stage: str,
        message: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        record = AuditEventRecord(
            audit_id=audit_id,
            event_type=event_type,
            stage=stage,
            message=message,
            payload_json=payload or {},
            created_at=utcnow(),
        )
        async with self._db.session() as session:
            session.add(record)
            await session.commit()
            await session.refresh(record)
        return AuditEvent(
            id=record.id,
            audit_id=record.audit_id,
            event_type=record.event_type,
            stage=record.stage,
            message=record.message,
            payload=record.payload_json or {},
            created_at=record.created_at,
        )

    async def get_events_since(self, audit_id: str, last_event_id: int = 0) -> List[AuditEvent]:
        async with self._db.session() as session:
            rows = (
                await session.scalars(
                    select(AuditEventRecord)
                    .where(
                        AuditEventRecord.audit_id == audit_id,
                        AuditEventRecord.id > last_event_id,
                    )
                    .order_by(AuditEventRecord.id.asc())
                )
            ).all()
        return [
            AuditEvent(
                id=r.id,
                audit_id=r.audit_id,
                event_type=r.event_type,
                stage=r.stage,
                message=r.message,
                payload=r.payload_json or {},
                created_at=r.created_at,
            )
            for r in rows
        ]

    async def save_artifact(
        self,
        *,
        artifact_id: str,
        audit_id: str,
        artifact_type: str,
        filename: str,
        content_type: str,
        size_bytes: int,
        file_path: str,
        sha256: str,
    ) -> ArtifactSummary:
        record = ArtifactRecord(
            artifact_id=artifact_id,
            audit_id=audit_id,
            artifact_type=artifact_type,
            filename=filename,
            content_type=content_type,
            size_bytes=size_bytes,
            file_path=file_path,
            sha256=sha256,
            created_at=utcnow(),
        )
        async with self._db.session() as session:
            session.add(record)
            await session.commit()
            await session.refresh(record)
        return self._to_artifact_summary(record)

    async def list_artifacts(self, audit_id: str) -> List[ArtifactSummary]:
        async with self._db.session() as session:
            rows = (
                await session.scalars(
                    select(ArtifactRecord)
                    .where(ArtifactRecord.audit_id == audit_id)
                    .order_by(ArtifactRecord.created_at.asc())
                )
            ).all()
        return [self._to_artifact_summary(r) for r in rows]

    async def get_artifact(self, audit_id: str, artifact_id: str) -> Optional[ArtifactRecord]:
        async with self._db.session() as session:
            return await session.scalar(
                select(ArtifactRecord).where(
                    ArtifactRecord.audit_id == audit_id,
                    ArtifactRecord.artifact_id == artifact_id,
                )
            )

    async def list_audits(self, limit: int = 50) -> List[AuditSummary]:
        async with self._db.session() as session:
            rows = (
                await session.scalars(
                    select(AuditRecord).order_by(desc(AuditRecord.created_at)).limit(limit)
                )
            ).all()
            summaries: List[AuditSummary] = []
            for r in rows:
                inv = await session.scalar(
                    select(OpenAPIInventoryRecord).where(OpenAPIInventoryRecord.audit_id == r.id)
                )
                sc_count = len(
                    (
                        await session.scalars(
                            select(TestScenarioRecord.id).where(TestScenarioRecord.audit_id == r.id)
                        )
                    ).all()
                )
                f_count = len(
                    (
                        await session.scalars(
                            select(FindingRecord.id).where(FindingRecord.audit_id == r.id)
                        )
                    ).all()
                )
                ep_count = len((inv.inventory_json or {}).get("endpoints", [])) if inv else 0
                summaries.append(self._to_summary(r, ep_count, sc_count, f_count))
        return summaries

    async def get_audit_detail(self, audit_id: str) -> Optional[AuditDetail]:
        async with self._db.session() as session:
            record = await session.get(AuditRecord, audit_id)
            if record is None:
                return None
            inv_row = await session.scalar(
                select(OpenAPIInventoryRecord).where(OpenAPIInventoryRecord.audit_id == audit_id)
            )
            sc_rows = (
                await session.scalars(
                    select(TestScenarioRecord)
                    .where(TestScenarioRecord.audit_id == audit_id)
                    .order_by(TestScenarioRecord.id.asc())
                )
            ).all()
            ex_rows = (
                await session.scalars(
                    select(ExecutionResultRecord)
                    .where(ExecutionResultRecord.audit_id == audit_id)
                    .order_by(ExecutionResultRecord.id.asc())
                )
            ).all()
            f_rows = (
                await session.scalars(
                    select(FindingRecord)
                    .where(FindingRecord.audit_id == audit_id)
                    .order_by(FindingRecord.finding_risk_score.desc(), FindingRecord.id.asc())
                )
            ).all()
            risk_row = await session.scalar(
                select(RiskAssessmentRecord).where(RiskAssessmentRecord.audit_id == audit_id)
            )
            ev_rows = (
                await session.scalars(
                    select(AuditEventRecord)
                    .where(AuditEventRecord.audit_id == audit_id)
                    .order_by(AuditEventRecord.id.asc())
                )
            ).all()
            art_rows = (
                await session.scalars(
                    select(ArtifactRecord)
                    .where(ArtifactRecord.audit_id == audit_id)
                    .order_by(ArtifactRecord.created_at.asc())
                )
            ).all()

        inventory = OpenAPIInventory(**inv_row.inventory_json) if inv_row else None
        scenarios = [TestScenario(**r.scenario_json) for r in sc_rows]
        executions = [ExecutionResult(**r.result_json) for r in ex_rows]
        findings = [Finding(**r.finding_json) for r in f_rows]
        risk_assessment = RiskAssessment(**risk_row.assessment_json) if risk_row else None
        events = [
            AuditEvent(
                id=r.id,
                audit_id=r.audit_id,
                event_type=r.event_type,
                stage=r.stage,
                message=r.message,
                payload=r.payload_json or {},
                created_at=r.created_at,
            )
            for r in ev_rows
        ]
        artifacts = [self._to_artifact_summary(r) for r in art_rows]

        ep_count = len(inventory.endpoints) if inventory else 0
        summary = self._to_summary(record, ep_count, len(scenarios), len(findings))

        return AuditDetail(
            **summary.model_dump(),
            auth_config_redacted=record.auth_config_redacted or {},
            authorization_confirmed=record.authorization_confirmed,
            inventory=inventory,
            strategy_summary=record.strategy_summary,
            scenarios=scenarios,
            execution_results=executions,
            findings=findings,
            risk_assessment=risk_assessment,
            artifacts=artifacts,
            events=events,
        )

    async def compare_audits(self, base_audit_id: str, target_audit_id: str) -> Optional[AuditComparison]:
        base = await self.get_audit_detail(base_audit_id)
        target = await self.get_audit_detail(target_audit_id)
        if base is None or target is None:
            return None

        base_score = base.overall_risk_score or 0.0
        target_score = target.overall_risk_score or 0.0
        base_titles = {f.title for f in base.findings}
        target_titles = {f.title for f in target.findings}

        severities = ["critical", "high", "medium", "low", "info"]
        base_sev = {s: sum(1 for f in base.findings if f.severity.value == s) for s in severities}
        target_sev = {s: sum(1 for f in target.findings if f.severity.value == s) for s in severities}

        return AuditComparison(
            base_audit=AuditSummary(**base.model_dump(include=set(AuditSummary.model_fields.keys()))),
            target_audit=AuditSummary(**target.model_dump(include=set(AuditSummary.model_fields.keys()))),
            risk_score_delta=round(target_score - base_score, 1),
            finding_count_delta=len(target.findings) - len(base.findings),
            severity_deltas={s: target_sev[s] - base_sev[s] for s in severities},
            new_finding_titles=sorted(target_titles - base_titles),
            resolved_finding_titles=sorted(base_titles - target_titles),
            persisting_finding_titles=sorted(base_titles & target_titles),
        )

    @staticmethod
    def _to_summary(
        record: AuditRecord,
        total_endpoints: int,
        total_scenarios: int,
        total_findings: int,
    ) -> AuditSummary:
        return AuditSummary(
            id=record.id,
            target_name=record.target_name,
            base_url=record.base_url,
            openapi_url=record.openapi_url,
            status=AuditStatus(record.status),
            current_stage=record.current_stage,
            overall_risk_score=record.overall_risk_score,
            risk_category=record.risk_category,
            total_endpoints=total_endpoints,
            total_scenarios=total_scenarios,
            total_findings=total_findings,
            architect_mode=record.architect_mode,
            diagnostician_mode=record.diagnostician_mode,
            use_demo_target=record.use_demo_target,
            error_message=record.error_message,
            created_at=record.created_at,
            started_at=record.started_at,
            completed_at=record.completed_at,
        )

    @staticmethod
    def _to_artifact_summary(record: ArtifactRecord) -> ArtifactSummary:
        return ArtifactSummary(
            artifact_id=record.artifact_id,
            audit_id=record.audit_id,
            artifact_type=record.artifact_type,
            filename=record.filename,
            content_type=record.content_type,
            size_bytes=record.size_bytes,
            sha256=record.sha256,
            created_at=record.created_at,
        )
