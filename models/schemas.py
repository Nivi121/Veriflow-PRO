"""Pydantic v2 schemas for VeriFlow Pro API, agents, risk engine, and artifacts."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class AuditStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class PipelineStage(str, Enum):
    DISCOVER = "DISCOVER"
    PLAN = "PLAN"
    EXECUTE = "EXECUTE"
    DIAGNOSE = "DIAGNOSE"
    RECOMMEND = "RECOMMEND"
    VERIFY = "VERIFY"


class ScenarioCategory(str, Enum):
    HAPPY_PATH = "happy_path"
    BOUNDARY = "boundary"
    INVALID_INPUT = "invalid_input"
    SAFE_FUZZ = "safe_fuzz"
    AUTHENTICATION = "authentication"
    SECURITY = "security"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AuthType(str, Enum):
    NONE = "none"
    BEARER = "bearer"
    API_KEY = "api_key"
    BASIC = "basic"


class AuthConfig(BaseModel):
    """Optional authentication configuration provided for an audit."""

    auth_type: AuthType = Field(default=AuthType.NONE)
    header_name: str = Field(default="Authorization", max_length=128)
    token: Optional[str] = Field(default=None, max_length=4096)

    @field_validator("header_name")
    @classmethod
    def validate_header_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or any(ch in cleaned for ch in ("\r", "\n", ":")):
            raise ValueError("Invalid header name.")
        return cleaned


class AuditCreateRequest(BaseModel):
    """Request payload for creating a new API audit."""

    target_name: Optional[str] = Field(default=None, max_length=120)
    base_url: str = Field(..., min_length=3, max_length=2048)
    openapi_url: Optional[str] = Field(default=None, max_length=2048)
    auth_config: Optional[AuthConfig] = Field(default=None)
    authorization_confirmed: bool = Field(
        ..., description="Explicit confirmation that the target API is authorized for testing."
    )
    use_demo_target: bool = Field(
        default=False,
        description="Set true when auditing the configured isolated Demo Target API.",
    )


# ---------------------------------------------------------------------------
# OpenAPI Inventory Schemas
# ---------------------------------------------------------------------------


class ParameterSpec(BaseModel):
    name: str
    location: str = Field(alias="in", default="query")
    required: bool = False
    schema_def: Dict[str, Any] = Field(default_factory=dict)
    description: Optional[str] = None

    model_config = {"populate_by_name": True}


class EndpointSpec(BaseModel):
    endpoint_key: str  # e.g., "GET /api/v1/orders/{order_id}"
    method: str
    path: str
    summary: Optional[str] = None
    description: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    parameters: List[ParameterSpec] = Field(default_factory=list)
    request_body_schema: Optional[Dict[str, Any]] = None
    request_body_required: bool = False
    response_schemas: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    security_requirements: List[Dict[str, List[str]]] = Field(default_factory=list)
    requires_auth: bool = False


class OpenAPIInventory(BaseModel):
    title: str
    api_version: str
    description: Optional[str] = None
    spec_version: str = "3.0.0"
    spec_hash: str
    servers: List[str] = Field(default_factory=list)
    security_schemes: Dict[str, Any] = Field(default_factory=dict)
    global_security: List[Dict[str, List[str]]] = Field(default_factory=list)
    endpoints: List[EndpointSpec] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Agent 1 — Architect Agent Schemas
# ---------------------------------------------------------------------------


class KeyValuePair(BaseModel):
    key: str
    value: str


class TestScenario(BaseModel):
    scenario_id: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=3, max_length=160)
    category: ScenarioCategory
    target_endpoint_key: str
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    path: str = Field(..., min_length=1, max_length=512)
    query_params: List[KeyValuePair] = Field(default_factory=list)
    headers: List[KeyValuePair] = Field(default_factory=list)
    body_json: Optional[str] = Field(
        default=None,
        description="Optional JSON-encoded request body string for POST/PUT/PATCH requests.",
    )
    include_auth: bool = Field(
        default=True,
        description="Whether to attach user-configured auth credentials if available.",
    )
    rationale: str = Field(..., min_length=10, max_length=1000)
    expected_status_codes: List[int] = Field(..., min_length=1)
    expected_behavior: str = Field(..., min_length=5, max_length=500)


class ArchitectPlan(BaseModel):
    """Structured output returned by the Architect Agent (strictly 6 scenarios)."""

    strategy_summary: str = Field(..., min_length=10, max_length=1200)
    scenarios: List[TestScenario] = Field(..., min_length=6, max_length=6)


# ---------------------------------------------------------------------------
# Agent 2 — Executor Agent Schemas
# ---------------------------------------------------------------------------


class SecretDetection(BaseModel):
    pattern_name: str
    location: str  # "response_body" | "response_header"
    masked_preview: str
    confidence: float = Field(ge=0.0, le=1.0)


class SchemaDriftIssue(BaseModel):
    status_code: int
    issue_type: str  # missing_field | type_mismatch | invalid_json | unexpected_structure
    field_path: str
    expected: str
    actual: str


class ExecutionResult(BaseModel):
    scenario_id: str
    scenario_name: str
    category: ScenarioCategory
    method: str
    target_url: str
    path: str
    request_headers_redacted: Dict[str, str] = Field(default_factory=dict)
    request_body_redacted: Optional[str] = None
    status_code: Optional[int] = None
    latency_ms: float = 0.0
    passed: bool
    failure_types: List[str] = Field(default_factory=list)
    expected_status_codes: List[int] = Field(default_factory=list)
    response_headers_redacted: Dict[str, str] = Field(default_factory=dict)
    response_body_redacted: str = ""
    response_truncated: bool = False
    schema_drift_issues: List[SchemaDriftIssue] = Field(default_factory=list)
    secret_detections: List[SecretDetection] = Field(default_factory=list)
    retries: int = 0
    error_message: Optional[str] = None
    executed_at: datetime


# ---------------------------------------------------------------------------
# Agent 3 — Diagnostician Agent Schemas
# ---------------------------------------------------------------------------


class DiagnosticFindingInput(BaseModel):
    """Schema-constrained finding produced by the Diagnostician LLM."""

    scenario_id: str
    title: str = Field(..., min_length=4, max_length=180)
    severity: Severity
    category: str = Field(..., min_length=2, max_length=64)
    confirmed_evidence: str = Field(..., min_length=10, max_length=1500)
    inferred_root_cause: str = Field(..., min_length=10, max_length=1500)
    explanation: str = Field(..., min_length=10, max_length=2000)
    vulnerable_pattern: str = Field(..., min_length=10, max_length=3000)
    suggested_patch: str = Field(..., min_length=10, max_length=4000)
    confidence: float = Field(..., ge=0.0, le=1.0)


class DiagnosticianReport(BaseModel):
    executive_notes: str = Field(..., min_length=10, max_length=2000)
    findings: List[DiagnosticFindingInput] = Field(default_factory=list)


class Finding(BaseModel):
    finding_id: str
    scenario_id: str
    endpoint: str
    method: str
    title: str
    severity: Severity
    category: str
    confirmed_evidence: str
    inferred_root_cause: str
    explanation: str
    vulnerable_pattern: str
    suggested_patch: str
    confidence: float = Field(ge=0.0, le=1.0)
    finding_risk_score: float = Field(ge=0.0, le=100.0)
    exploitability: float = Field(ge=0.0, le=1.0)
    exposure: float = Field(ge=0.0, le=1.0)
    reproducibility: float = Field(ge=0.0, le=1.0)
    potential_impact: float = Field(ge=0.0, le=1.0)
    curl_command: str


# ---------------------------------------------------------------------------
# Risk Engine Schemas
# ---------------------------------------------------------------------------


class FindingRiskBreakdown(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    score: float = Field(ge=0.0, le=100.0)
    exploitability: float
    exposure: float
    reproducibility: float
    confidence: float
    potential_impact: float
    priority: str  # P0, P1, P2, P3
    rationale: str


class RiskAssessment(BaseModel):
    overall_score: float = Field(ge=0.0, le=100.0)
    risk_category: Literal["Critical", "High", "Medium", "Low", "Minimal"]
    severity_counts: Dict[str, int] = Field(default_factory=dict)
    finding_scores: List[FindingRiskBreakdown] = Field(default_factory=list)
    explanation: str
    recommended_priority: List[str] = Field(default_factory=list)
    remediation_steps: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# API & Artifact Response Schemas
# ---------------------------------------------------------------------------


class ArtifactSummary(BaseModel):
    artifact_id: str
    audit_id: str
    artifact_type: str
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    created_at: datetime


class AuditEvent(BaseModel):
    id: int
    audit_id: str
    event_type: str
    stage: str
    message: str
    payload: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AuditSummary(BaseModel):
    id: str
    target_name: str
    base_url: str
    openapi_url: str
    status: AuditStatus
    current_stage: str
    overall_risk_score: Optional[float] = None
    risk_category: Optional[str] = None
    total_endpoints: int = 0
    total_scenarios: int = 0
    total_findings: int = 0
    architect_mode: Optional[str] = None
    diagnostician_mode: Optional[str] = None
    use_demo_target: bool = False
    error_message: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class AuditDetail(AuditSummary):
    auth_config_redacted: Dict[str, Any] = Field(default_factory=dict)
    authorization_confirmed: bool
    inventory: Optional[OpenAPIInventory] = None
    strategy_summary: Optional[str] = None
    scenarios: List[TestScenario] = Field(default_factory=list)
    execution_results: List[ExecutionResult] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    risk_assessment: Optional[RiskAssessment] = None
    artifacts: List[ArtifactSummary] = Field(default_factory=list)
    events: List[AuditEvent] = Field(default_factory=list)


class AuditComparison(BaseModel):
    base_audit: AuditSummary
    target_audit: AuditSummary
    risk_score_delta: float
    finding_count_delta: int
    severity_deltas: Dict[str, int]
    new_finding_titles: List[str]
    resolved_finding_titles: List[str]
    persisting_finding_titles: List[str]
