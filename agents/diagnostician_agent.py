"""Agent 3 — Diagnostician Agent: Evidence-based root cause analysis and FastAPI patch synthesis."""

from __future__ import annotations

import json
import logging
import shlex
from typing import Dict, List, Optional, Tuple

from google import genai
from google.genai import types

from core.config import Settings, get_settings
from models.schemas import (
    DiagnosticFindingInput,
    DiagnosticianReport,
    EndpointSpec,
    ExecutionResult,
    Finding,
    OpenAPIInventory,
    Severity,
    TestScenario,
)
from services.risk_engine import derive_risk_factors, score_single_finding

logger = logging.getLogger(__name__)


def build_sanitized_curl(scenario: TestScenario, result: ExecutionResult) -> str:
    """Build a sanitized, reproducible cURL command with no raw credentials."""
    url = result.target_url
    if scenario.query_params:
        qs = "&".join(f"{kv.key}={kv.value}" for kv in scenario.query_params)
        url = f"{url}?{qs}"

    parts = ["curl", "-i", "-sS", "-X", result.method, shlex.quote(url)]
    for h_key, h_val in result.request_headers_redacted.items():
        if h_key.lower() == "user-agent":
            continue
        if h_val == "[REDACTED_HEADER]":
            parts.extend(["-H", shlex.quote(f"{h_key}: Bearer <REDACTED_TOKEN>")])
        else:
            parts.extend(["-H", shlex.quote(f"{h_key}: {h_val}")])

    if scenario.include_auth and not any(k.lower() == "authorization" for k in result.request_headers_redacted):
        parts.extend(["-H", shlex.quote("Authorization: Bearer <REDACTED_TOKEN>")])

    if result.request_body_redacted:
        parts.extend(["-d", shlex.quote(result.request_body_redacted)])

    return " ".join(parts)


def _has_anomaly(result: ExecutionResult) -> bool:
    return (
        not result.passed
        or bool(result.failure_types)
        or bool(result.secret_detections)
        or bool(result.schema_drift_issues)
    )


def _build_deterministic_diagnosis(
    anomalies: List[ExecutionResult],
    scenario_map: Dict[str, TestScenario],
) -> List[DiagnosticFindingInput]:
    """Produce strictly evidence-grounded findings without calling an external LLM."""
    items: List[DiagnosticFindingInput] = []
    for res in anomalies:
        sc = scenario_map.get(res.scenario_id)
        if "secret_exposure" in res.failure_types or res.secret_detections:
            previews = ", ".join(
                f"{d.pattern_name} ({d.masked_preview} in {d.location})" for d in res.secret_detections
            )
            items.append(
                DiagnosticFindingInput(
                    scenario_id=res.scenario_id,
                    title=f"Sensitive Secret Exposure on {res.method} {res.path}",
                    severity=Severity.CRITICAL,
                    category="secret_exposure",
                    confirmed_evidence=(
                        f"HTTP {res.status_code} response on {res.method} {res.path} contained secret pattern(s): "
                        f"{previews}. Body snippet (redacted): {res.response_body_redacted[:240]}"
                    ),
                    inferred_root_cause=(
                        "Diagnostic or configuration endpoint serializes internal environment/API credentials "
                        "directly in the HTTP response without authentication or secret scrubbing."
                    ),
                    explanation=(
                        "Exposing API keys or credentials over an unauthenticated endpoint allows any caller "
                        "to extract secrets and compromise downstream integrations. Remove secret fields from "
                        "API responses and enforce authentication on diagnostic routes."
                    ),
                    vulnerable_pattern=(
                        '@app.get("/api/v1/config/debug")\n'
                        "def debug_config():\n"
                        '    return {"api_key": os.getenv("INTERNAL_API_KEY")}'
                    ),
                    suggested_patch=(
                        '@app.get("/api/v1/config/debug", dependencies=[Depends(require_admin)])\n'
                        "def debug_config():\n"
                        '    return {"status": "ok", "api_key_configured": bool(os.getenv("INTERNAL_API_KEY"))}'
                    ),
                    confidence=0.98,
                )
            )
        elif "server_error_5xx" in res.failure_types or (res.status_code is not None and res.status_code >= 500):
            items.append(
                DiagnosticFindingInput(
                    scenario_id=res.scenario_id,
                    title=f"Unhandled Server Error (HTTP {res.status_code}) on {res.method} {res.path}",
                    severity=Severity.HIGH,
                    category="server_error",
                    confirmed_evidence=(
                        f"{res.method} {res.path} returned HTTP {res.status_code} (expected {res.expected_status_codes}) "
                        f"in {res.latency_ms}ms. Response: {res.response_body_redacted[:240]}"
                    ),
                    inferred_root_cause=(
                        "Endpoint handler lacks boundary validation or exception guarding for edge-case inputs "
                        "(such as zero divisor or invalid domain state), causing an unhandled server exception."
                    ),
                    explanation=(
                        "Returning HTTP 500 on client-controllable boundary inputs degrades service reliability "
                        "and risks information leakage. Validate numeric bounds at the FastAPI Query/Body layer "
                        "with gt=0 or raise HTTPException(status_code=422/400)."
                    ),
                    vulnerable_pattern=(
                        '@app.get("/api/v1/analytics/ratio")\n'
                        "def compute_ratio(total: float, count: int):\n"
                        "    return {'ratio': total / count}  # Unhandled ZeroDivisionError when count == 0"
                    ),
                    suggested_patch=(
                        "from fastapi import HTTPException, Query\n\n"
                        '@app.get("/api/v1/analytics/ratio")\n'
                        "def compute_ratio(total: float, count: int = Query(..., gt=0)):\n"
                        "    if count <= 0:\n"
                        '        raise HTTPException(status_code=422, detail="count must be greater than zero")\n'
                        '    return {"ratio": round(total / count, 4)}'
                    ),
                    confidence=0.94,
                )
            )
        elif "schema_drift" in res.failure_types or res.schema_drift_issues:
            drift_summary = "; ".join(
                f"{d.field_path}: expected {d.expected}, actual {d.actual}"
                for d in res.schema_drift_issues
            )
            items.append(
                DiagnosticFindingInput(
                    scenario_id=res.scenario_id,
                    title=f"OpenAPI Response Schema Drift on {res.method} {res.path}",
                    severity=Severity.MEDIUM,
                    category="schema_drift",
                    confirmed_evidence=(
                        f"HTTP {res.status_code} response violated declared OpenAPI response schema: {drift_summary}."
                    ),
                    inferred_root_cause=(
                        "Route handler returns an untyped dictionary or outdated field names without enforcing "
                        "the declared Pydantic response_model."
                    ),
                    explanation=(
                        "Schema drift breaks typed SDKs, API gateways, and downstream consumers. Enforce "
                        "response_model=... on the FastAPI route decorator so FastAPI validates and serializes "
                        "responses consistently with the OpenAPI contract."
                    ),
                    vulnerable_pattern=(
                        '@app.get("/api/v1/users/{user_id}/profile", response_model=UserProfile)\n'
                        "def get_profile(user_id: int):\n"
                        '    return {"id": str(user_id), "handle": "alex", "active": "yes"}'
                    ),
                    suggested_patch=(
                        '@app.get("/api/v1/users/{user_id}/profile", response_model=UserProfile)\n'
                        "def get_profile(user_id: int) -> UserProfile:\n"
                        '    return UserProfile(user_id=user_id, username="alex", tier="pro", active=True)'
                    ),
                    confidence=0.95,
                )
            )
        elif "auth_bypass" in res.failure_types:
            items.append(
                DiagnosticFindingInput(
                    scenario_id=res.scenario_id,
                    title=f"Missing Authentication Enforcement on {res.method} {res.path}",
                    severity=Severity.HIGH,
                    category="auth_bypass",
                    confirmed_evidence=(
                        f"Unauthenticated {res.method} request to auth-declared endpoint {res.path} returned "
                        f"HTTP {res.status_code} instead of 401/403."
                    ),
                    inferred_root_cause=(
                        "Route declares OpenAPI security metadata but omits a server-side FastAPI security dependency."
                    ),
                    explanation=(
                        "Security declarations in OpenAPI are documentation only unless enforced by middleware "
                        "or Depends(...) guards. Enforce token verification on every protected route."
                    ),
                    vulnerable_pattern=(
                        '@app.post("/api/v1/payments/authorize")\n'
                        "def authorize_payment(payload: PaymentRequest):\n"
                        '    return {"authorized": True}'
                    ),
                    suggested_patch=(
                        "from fastapi import Depends, HTTPException, status\n\n"
                        '@app.post("/api/v1/payments/authorize")\n'
                        "def authorize_payment(payload: PaymentRequest, user=Depends(verify_bearer_token)):\n"
                        '    return {"authorized": True, "subject": user.sub}'
                    ),
                    confidence=0.92,
                )
            )
        else:
            err_detail = res.error_message or f"Unexpected HTTP {res.status_code} (expected {res.expected_status_codes})"
            items.append(
                DiagnosticFindingInput(
                    scenario_id=res.scenario_id,
                    title=f"Contract Deviation on {res.method} {res.path}",
                    severity=Severity.MEDIUM if res.status_code is not None else Severity.HIGH,
                    category="contract_deviation",
                    confirmed_evidence=(
                        f"Scenario '{sc.name if sc else res.scenario_id}' observed: {err_detail}. "
                        f"Failure types: {', '.join(res.failure_types)}."
                    ),
                    inferred_root_cause=(
                        "Endpoint behavior diverged from expected OpenAPI status code or timed out under test input."
                    ),
                    explanation=(
                        "Align endpoint validation, status codes, and timeout handling with the OpenAPI contract."
                    ),
                    vulnerable_pattern=(
                        f'@app.{res.method.lower()}("{res.path}")\n'
                        "async def handler():\n"
                        "    # Missing strict input validation or explicit status handling\n"
                        "    ..."
                    ),
                    suggested_patch=(
                        f'@app.{res.method.lower()}("{res.path}")\n'
                        "async def handler():\n"
                        "    # Validate request inputs and return explicit FastAPI HTTPException on invalid state\n"
                        "    ..."
                    ),
                    confidence=0.80,
                )
            )
    return items


class DiagnosticianAgent:
    """Agent 3: Analyzes confirmed execution anomalies and generates grounded FastAPI remediations."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._explicit_settings = settings is not None
        self._settings = settings or get_settings()

    async def diagnose(
        self,
        *,
        inventory: OpenAPIInventory,
        scenarios: List[TestScenario],
        execution_results: List[ExecutionResult],
    ) -> Tuple[List[Finding], str, str]:
        """Analyze execution results and return (findings, executive_notes, mode_used)."""
        anomalies = [r for r in execution_results if _has_anomaly(r)]
        if not anomalies:
            return (
                [],
                f"All {len(execution_results)} executed scenario(s) passed with no confirmed 5xx errors, "
                "schema drift, or secret disclosures.",
                self._settings.gemini_model if self._settings.has_gemini_key else "deterministic-fallback",
            )

        scenario_map = {s.scenario_id: s for s in scenarios}
        endpoint_map: Dict[str, EndpointSpec] = {ep.endpoint_key: ep for ep in inventory.endpoints}
        result_map = {r.scenario_id: r for r in anomalies}
        allowed_ids = set(result_map.keys())

        raw_findings: List[DiagnosticFindingInput] = []
        executive_notes = ""
        mode_used = "deterministic-fallback"

        if not self._explicit_settings and not self._settings.has_gemini_key:
            latest = get_settings()
            if latest.has_gemini_key:
                self._settings = latest

        if self._settings.has_gemini_key:
            evidence_dossier = [
                {
                    "scenario_id": r.scenario_id,
                    "scenario_name": r.scenario_name,
                    "category": r.category.value,
                    "method": r.method,
                    "path": r.path,
                    "status_code": r.status_code,
                    "expected_status_codes": r.expected_status_codes,
                    "latency_ms": r.latency_ms,
                    "failure_types": r.failure_types,
                    "schema_drift_issues": [d.model_dump() for d in r.schema_drift_issues],
                    "secret_detections": [s.model_dump() for s in r.secret_detections],
                    "response_body_redacted": r.response_body_redacted[:800],
                    "error_message": r.error_message,
                }
                for r in anomalies
            ]
            prompt = (
                "You are VeriFlow Pro's Diagnostician Agent (Agent 3). Perform evidence-based root cause analysis "
                "ONLY for the confirmed execution anomalies in the dossier below.\n\n"
                "CRITICAL RULES:\n"
                "1. NEVER invent findings or reference scenarios not present in the dossier.\n"
                "2. In `confirmed_evidence`, state ONLY directly observed HTTP facts (status code, schema drift fields, masked secret detection).\n"
                "3. In `inferred_root_cause`, clearly frame probable code-level cause.\n"
                "4. Provide concrete FastAPI `vulnerable_pattern` and `suggested_patch` code snippets.\n"
                "5. Do NOT compute numerical 0-100 risk scores; only provide `severity` and `confidence` (0.0-1.0).\n\n"
                f"API: {inventory.title} ({inventory.api_version})\n"
                f"Confirmed Anomaly Dossier:\n{json.dumps(evidence_dossier, indent=2)}"
            )
            try:
                client = genai.Client(api_key=self._settings.gemini_api_key)
                response = await client.aio.models.generate_content(
                    model=self._settings.gemini_model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=DiagnosticianReport,
                        temperature=0.1,
                    ),
                )
                parsed = response.parsed
                report = (
                    parsed
                    if isinstance(parsed, DiagnosticianReport)
                    else DiagnosticianReport.model_validate_json(response.text)
                )
                # Filter strictly to confirmed anomaly scenario IDs to prevent hallucinated findings
                valid_llm_findings = [f for f in report.findings if f.scenario_id in allowed_ids]
                if valid_llm_findings:
                    raw_findings = valid_llm_findings
                    executive_notes = report.executive_notes
                    mode_used = self._settings.gemini_model
            except Exception as exc:
                logger.warning(
                    "Gemini Diagnostician failed (%s); using deterministic evidence-based diagnostics.",
                    exc,
                )

        if not raw_findings:
            raw_findings = _build_deterministic_diagnosis(anomalies, scenario_map)
            executive_notes = (
                f"Confirmed {len(raw_findings)} issue(s) across {len(execution_results)} executed scenario(s) "
                "based on observed HTTP status codes, schema validation, and secret scanning."
            )
            mode_used = "deterministic-fallback"

        # Ensure every anomalous scenario has at least one finding if LLM skipped one
        covered_ids = {f.scenario_id for f in raw_findings}
        missing_anomalies = [r for r in anomalies if r.scenario_id not in covered_ids]
        if missing_anomalies:
            raw_findings.extend(_build_deterministic_diagnosis(missing_anomalies, scenario_map))

        findings: List[Finding] = []
        for idx, item in enumerate(raw_findings, start=1):
            res = result_map[item.scenario_id]
            sc = scenario_map.get(item.scenario_id)
            ep = endpoint_map.get(sc.target_endpoint_key) if sc else None
            requires_auth = ep.requires_auth if ep else False
            has_secret = bool(res.secret_detections) or "secret_exposure" in res.failure_types
            has_drift = bool(res.schema_drift_issues) or "schema_drift" in res.failure_types

            exploitability, exposure, reproducibility, impact = derive_risk_factors(
                severity=item.severity,
                category=item.category,
                confidence=item.confidence,
                requires_auth=requires_auth,
                status_code=res.status_code,
                has_secret_exposure=has_secret,
                has_schema_drift=has_drift,
            )
            f_score = score_single_finding(
                severity=item.severity,
                exploitability=exploitability,
                exposure=exposure,
                reproducibility=reproducibility,
                confidence=item.confidence,
                potential_impact=impact,
            )

            findings.append(
                Finding(
                    finding_id=f"fnd_{idx:02d}",
                    scenario_id=item.scenario_id,
                    endpoint=res.path,
                    method=res.method,
                    title=item.title,
                    severity=item.severity,
                    category=item.category,
                    confirmed_evidence=item.confirmed_evidence,
                    inferred_root_cause=item.inferred_root_cause,
                    explanation=item.explanation,
                    vulnerable_pattern=item.vulnerable_pattern,
                    suggested_patch=item.suggested_patch,
                    confidence=round(item.confidence, 2),
                    finding_risk_score=f_score,
                    exploitability=exploitability,
                    exposure=exposure,
                    reproducibility=reproducibility,
                    potential_impact=impact,
                    curl_command=build_sanitized_curl(sc, res) if sc else f"curl -X {res.method} {res.target_url}",
                )
            )

        findings.sort(key=lambda f: f.finding_risk_score, reverse=True)
        return findings, executive_notes, mode_used
