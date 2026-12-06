"""Deterministic, explainable risk scoring engine (0-100 scale)."""

from __future__ import annotations

from typing import Dict, List, Tuple

from models.schemas import (
    ExecutionResult,
    Finding,
    FindingRiskBreakdown,
    RiskAssessment,
    Severity,
)

_SEVERITY_BASE_SCORES: Dict[Severity, float] = {
    Severity.CRITICAL: 90.0,
    Severity.HIGH: 72.0,
    Severity.MEDIUM: 48.0,
    Severity.LOW: 24.0,
    Severity.INFO: 10.0,
}

_PRIORITY_THRESHOLDS: List[Tuple[float, str]] = [
    (80.0, "P0"),
    (60.0, "P1"),
    (35.0, "P2"),
    (0.0, "P3"),
]


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def derive_risk_factors(
    *,
    severity: Severity,
    category: str,
    confidence: float,
    requires_auth: bool,
    status_code: int | None,
    has_secret_exposure: bool,
    has_schema_drift: bool,
) -> Tuple[float, float, float, float]:
    """Deterministically compute (exploitability, exposure, reproducibility, potential_impact)."""
    cat = category.lower()

    if has_secret_exposure or "secret" in cat:
        exploitability = 0.95
        reproducibility = 0.98
        potential_impact = 0.98
    elif status_code is not None and status_code >= 500:
        exploitability = 0.85
        reproducibility = 0.95
        potential_impact = 0.80
    elif "auth" in cat:
        exploitability = 0.88
        reproducibility = 0.92
        potential_impact = 0.90
    elif has_schema_drift or "schema" in cat:
        exploitability = 0.60
        reproducibility = 0.95
        potential_impact = 0.55
    else:
        exploitability = 0.55 if severity in {Severity.HIGH, Severity.CRITICAL} else 0.40
        reproducibility = 0.80
        potential_impact = 0.65 if severity in {Severity.HIGH, Severity.CRITICAL} else 0.40

    # Unauthenticated endpoints have higher exposure than authenticated endpoints
    exposure = 0.95 if not requires_auth else 0.60
    if has_secret_exposure and not requires_auth:
        exposure = 1.0

    return (
        round(_clamp01(exploitability), 2),
        round(_clamp01(exposure), 2),
        round(_clamp01(reproducibility), 2),
        round(_clamp01(potential_impact), 2),
    )


def score_single_finding(
    *,
    severity: Severity,
    exploitability: float,
    exposure: float,
    reproducibility: float,
    confidence: float,
    potential_impact: float,
) -> float:
    """Compute a deterministic 0-100 risk score for an individual finding."""
    base = _SEVERITY_BASE_SCORES[severity]
    weighted_factor = (
        0.25 * _clamp01(exploitability)
        + 0.20 * _clamp01(exposure)
        + 0.20 * _clamp01(reproducibility)
        + 0.15 * _clamp01(confidence)
        + 0.20 * _clamp01(potential_impact)
    )
    score = base * (0.55 + 0.55 * weighted_factor)
    return round(max(0.0, min(100.0, score)), 1)


def _priority_for_score(score: float) -> str:
    for threshold, label in _PRIORITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "P3"


def categorize_overall_score(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    if score >= 10.0:
        return "Low"
    return "Minimal"


def calculate_risk_assessment(
    findings: List[Finding],
    execution_results: List[ExecutionResult] | None = None,
) -> RiskAssessment:
    """Calculate the deterministic overall audit risk assessment from confirmed findings."""
    severity_counts: Dict[str, int] = {s.value: 0 for s in Severity}
    breakdowns: List[FindingRiskBreakdown] = []

    for finding in findings:
        severity_counts[finding.severity.value] = severity_counts.get(finding.severity.value, 0) + 1
        f_score = score_single_finding(
            severity=finding.severity,
            exploitability=finding.exploitability,
            exposure=finding.exposure,
            reproducibility=finding.reproducibility,
            confidence=finding.confidence,
            potential_impact=finding.potential_impact,
        )
        priority = _priority_for_score(f_score)
        rationale = (
            f"Base severity={finding.severity.value} ({_SEVERITY_BASE_SCORES[finding.severity]:.0f}), "
            f"exploitability={finding.exploitability:.2f}, exposure={finding.exposure:.2f}, "
            f"reproducibility={finding.reproducibility:.2f}, confidence={finding.confidence:.2f}, "
            f"impact={finding.potential_impact:.2f} -> {f_score}/100 ({priority})."
        )
        breakdowns.append(
            FindingRiskBreakdown(
                finding_id=finding.finding_id,
                title=finding.title,
                severity=finding.severity,
                score=f_score,
                exploitability=finding.exploitability,
                exposure=finding.exposure,
                reproducibility=finding.reproducibility,
                confidence=finding.confidence,
                potential_impact=finding.potential_impact,
                priority=priority,
                rationale=rationale,
            )
        )

    breakdowns.sort(key=lambda item: item.score, reverse=True)

    if not breakdowns:
        executed_count = len(execution_results or [])
        return RiskAssessment(
            overall_score=0.0,
            risk_category="Minimal",
            severity_counts=severity_counts,
            finding_scores=[],
            explanation=(
                f"No confirmed failures, schema drift, or secret exposures were detected across "
                f"{executed_count} executed scenario(s)."
            ),
            recommended_priority=["Maintain regression suite in CI/CD pipeline."],
            remediation_steps=["No urgent remediations required based on executed scenarios."],
        )

    max_score = breakdowns[0].score
    remaining = [b.score for b in breakdowns[1:]]
    headroom = 100.0 - max_score
    additional_pressure = min(
        1.0,
        sum((score / 100.0) * (0.35 * (0.65**idx)) for idx, score in enumerate(remaining)),
    )
    overall_score = round(min(100.0, max_score + headroom * additional_pressure), 1)
    risk_category = categorize_overall_score(overall_score)

    recommended_priority = [
        f"[{b.priority}] {b.title} (Score {b.score}/100, {b.severity.value.upper()})"
        for b in breakdowns
    ]
    remediation_steps = [
        f"Address {b.finding_id} ({b.title}) - priority {b.priority} ({b.severity.value})."
        for b in breakdowns
    ]

    explanation = (
        f"Deterministic score {overall_score}/100 ({risk_category}) anchored by highest-risk "
        f"finding '{breakdowns[0].title}' ({max_score}/100) plus weighted compounding pressure "
        f"({additional_pressure:.2f}) from {len(remaining)} additional confirmed finding(s). "
        f"Counts: critical={severity_counts['critical']}, high={severity_counts['high']}, "
        f"medium={severity_counts['medium']}, low={severity_counts['low']}."
    )

    return RiskAssessment(
        overall_score=overall_score,
        risk_category=risk_category,  # type: ignore[arg-type]
        severity_counts=severity_counts,
        finding_scores=breakdowns,
        explanation=explanation,
        recommended_priority=recommended_priority,
        remediation_steps=remediation_steps,
    )
