"""Unit tests for the deterministic risk scoring engine."""

from __future__ import annotations

from models.schemas import Finding, Severity
from services.risk_engine import (
    calculate_risk_assessment,
    categorize_overall_score,
    derive_risk_factors,
    score_single_finding,
)


def _make_finding(
    fid: str,
    severity: Severity,
    *,
    exploitability: float = 0.85,
    exposure: float = 0.9,
    reproducibility: float = 0.95,
    confidence: float = 0.9,
    impact: float = 0.85,
) -> Finding:
    score = score_single_finding(
        severity=severity,
        exploitability=exploitability,
        exposure=exposure,
        reproducibility=reproducibility,
        confidence=confidence,
        potential_impact=impact,
    )
    return Finding(
        finding_id=fid,
        scenario_id=f"sc_{fid}",
        endpoint="/api/test",
        method="GET",
        title=f"Finding {fid}",
        severity=severity,
        category="test",
        confirmed_evidence="Observed HTTP failure",
        inferred_root_cause="Missing guard",
        explanation="Fix it",
        vulnerable_pattern="x = 1 / 0",
        suggested_patch="if y == 0: raise HTTPException(422)",
        confidence=confidence,
        finding_risk_score=score,
        exploitability=exploitability,
        exposure=exposure,
        reproducibility=reproducibility,
        potential_impact=impact,
        curl_command="curl -X GET https://api.example.com/api/test",
    )


def test_zero_findings_scores_zero_minimal() -> None:
    assessment = calculate_risk_assessment([])
    assert assessment.overall_score == 0.0
    assert assessment.risk_category == "Minimal"
    assert assessment.finding_scores == []


def test_scoring_is_deterministic_and_bounded() -> None:
    f1 = _make_finding("1", Severity.CRITICAL, exploitability=1.0, exposure=1.0, reproducibility=1.0, confidence=1.0, impact=1.0)
    f2 = _make_finding("2", Severity.HIGH)
    f3 = _make_finding("3", Severity.MEDIUM)

    a1 = calculate_risk_assessment([f1, f2, f3])
    a2 = calculate_risk_assessment([f3, f1, f2])  # Order independent
    assert a1.overall_score == a2.overall_score
    assert 80.0 <= a1.overall_score <= 100.0
    assert a1.risk_category == "Critical"
    assert a1.finding_scores[0].priority == "P0"


def test_severity_monotonicity() -> None:
    low = calculate_risk_assessment([_make_finding("l", Severity.LOW)]).overall_score
    med = calculate_risk_assessment([_make_finding("m", Severity.MEDIUM)]).overall_score
    high = calculate_risk_assessment([_make_finding("h", Severity.HIGH)]).overall_score
    crit = calculate_risk_assessment([_make_finding("c", Severity.CRITICAL)]).overall_score
    assert low < med < high < crit


def test_derive_factors_distinguishes_secret_and_auth() -> None:
    exp_pub, exposure_pub, repro_pub, imp_pub = derive_risk_factors(
        severity=Severity.CRITICAL,
        category="secret_exposure",
        confidence=0.98,
        requires_auth=False,
        status_code=200,
        has_secret_exposure=True,
        has_schema_drift=False,
    )
    _, exposure_auth, _, _ = derive_risk_factors(
        severity=Severity.MEDIUM,
        category="schema_drift",
        confidence=0.9,
        requires_auth=True,
        status_code=200,
        has_secret_exposure=False,
        has_schema_drift=True,
    )
    assert exposure_pub > exposure_auth
    assert exp_pub >= 0.9 and repro_pub >= 0.9 and imp_pub >= 0.9
    assert categorize_overall_score(85.0) == "Critical"
    assert categorize_overall_score(62.0) == "High"
    assert categorize_overall_score(40.0) == "Medium"
    assert categorize_overall_score(15.0) == "Low"
    assert categorize_overall_score(0.0) == "Minimal"
