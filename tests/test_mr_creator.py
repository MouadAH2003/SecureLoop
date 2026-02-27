"""
Tests for the MR Creator agent logic.

Tests that the MR Creator correctly:
- Renders the MR description template with variables
- Calculates deployment risk scores
- Validates MR output structure
"""

import json
import re
import pytest


# ──────────────────────────────────────────────
# Risk Score Calculator
# ──────────────────────────────────────────────

SEVERITY_SCORES = {
    "critical": 8,
    "high": 6,
    "medium": 4,
    "low": 2,
    "info": 0,
}


def calculate_risk_score(
    severity: str,
    confidence: float,
    auto_fixable: bool,
    files_changed_count: int,
) -> int:
    """Calculate deployment risk score (1-10).

    Args:
        severity: Vulnerability severity level.
        confidence: Analyzer confidence (0.0-1.0).
        auto_fixable: Whether the fix was marked auto-fixable.
        files_changed_count: Number of files changed.

    Returns:
        Risk score from 1-10.
    """
    base = SEVERITY_SCORES.get(severity, 4)
    confidence_penalty = (1 - confidence) * 3
    auto_fix_penalty = 0 if auto_fixable else 2
    file_penalty = min(files_changed_count - 1, 2)  # 0-2 penalty

    score = base * 0.5 + confidence_penalty + auto_fix_penalty + file_penalty
    return max(1, min(10, round(score)))


# ──────────────────────────────────────────────
# Template Rendering
# ──────────────────────────────────────────────


def render_template(template: str, variables: dict) -> str:
    """Simple template renderer replacing {{var}} with values."""
    result = template
    for key, value in variables.items():
        result = result.replace("{{" + key + "}}", str(value))
    return result


# ──────────────────────────────────────────────
# Sample Data
# ──────────────────────────────────────────────

SAMPLE_MR_OUTPUT = {
    "merge_request_iid": 42,
    "merge_request_url": "https://gitlab.com/project/-/merge_requests/42",
    "title": "🔒 SecureLoop: Fix CVE-2024-00001 — SQL Injection",
    "risk_score": 3,
    "risk_explanation": (
        "Low risk: high-confidence auto-fix, single file changed, "
        "parameterized query is a well-understood remediation"
    ),
    "reviewers_assigned": ["@security-team", "@backend-lead"],
    "labels": ["secureloop", "security", "auto-fix", "severity::high"],
    "issue_updated": True,
}


# ──────────────────────────────────────────────
# Tests: Risk Score
# ──────────────────────────────────────────────


class TestRiskScore:
    def test_low_risk_auto_fix(self):
        score = calculate_risk_score("high", 0.95, True, 1)
        assert 1 <= score <= 5, f"Expected low risk, got {score}"

    def test_high_risk_manual_fix(self):
        score = calculate_risk_score("critical", 0.5, False, 3)
        assert score >= 5, f"Expected high risk, got {score}"

    def test_info_severity_low_score(self):
        score = calculate_risk_score("info", 0.9, True, 1)
        assert score <= 3, f"Expected very low risk, got {score}"

    def test_score_bounded_1_to_10(self):
        # Extreme best case
        score_low = calculate_risk_score("info", 1.0, True, 1)
        assert score_low >= 1

        # Extreme worst case
        score_high = calculate_risk_score("critical", 0.0, False, 5)
        assert score_high <= 10

    def test_more_files_increases_risk(self):
        score_1 = calculate_risk_score("medium", 0.8, True, 1)
        score_3 = calculate_risk_score("medium", 0.8, True, 3)
        assert score_3 >= score_1


# ──────────────────────────────────────────────
# Tests: Template Rendering
# ──────────────────────────────────────────────


class TestTemplateRendering:
    def test_simple_variable_replacement(self):
        template = "Fix for {{cve_id}} (severity: {{severity}})"
        result = render_template(
            template, {"cve_id": "CVE-2024-00001", "severity": "high"}
        )
        assert "CVE-2024-00001" in result
        assert "high" in result

    def test_mr_title_format(self):
        title = SAMPLE_MR_OUTPUT["title"]
        assert "SecureLoop" in title
        assert "CVE-" in title

    def test_unreplaced_variables_remain(self):
        template = "{{known}} and {{unknown}}"
        result = render_template(template, {"known": "value"})
        assert "value" in result
        assert "{{unknown}}" in result


# ──────────────────────────────────────────────
# Tests: MR Output Validation
# ──────────────────────────────────────────────


def validate_mr_output(mr: dict) -> list[str]:
    """Validate MR creator output. Returns list of errors."""
    errors = []
    required = [
        "merge_request_iid",
        "merge_request_url",
        "title",
        "risk_score",
        "reviewers_assigned",
        "labels",
    ]

    for field in required:
        if field not in mr:
            errors.append(f"Missing required field: {field}")

    if mr.get("risk_score", 0) < 1 or mr.get("risk_score", 0) > 10:
        errors.append("risk_score must be between 1 and 10")

    url = mr.get("merge_request_url", "")
    if url and "merge_requests" not in url:
        errors.append(f"Invalid MR URL: {url}")

    if "secureloop" not in mr.get("labels", []):
        errors.append("Labels must include 'secureloop'")

    return errors


class TestMROutputValidation:
    def test_valid_output(self):
        errors = validate_mr_output(SAMPLE_MR_OUTPUT)
        assert errors == [], f"Validation errors: {errors}"

    def test_missing_fields(self):
        errors = validate_mr_output({"merge_request_iid": 1})
        assert len(errors) > 0

    def test_invalid_risk_score(self):
        mr = {**SAMPLE_MR_OUTPUT, "risk_score": 15}
        errors = validate_mr_output(mr)
        assert any("risk_score" in e for e in errors)

    def test_labels_include_secureloop(self):
        mr = {**SAMPLE_MR_OUTPUT, "labels": ["security"]}
        errors = validate_mr_output(mr)
        assert any("secureloop" in e for e in errors)
