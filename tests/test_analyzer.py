"""
Tests for the Analyzer agent output parsing and validation.

Tests that the analyzer's structured JSON output:
- Contains all required fields
- Has valid values for enums (fix_class, risk_reassessment)
- Correctly handles different vulnerability types
"""

import json
import pytest


# ──────────────────────────────────────────────
# Sample Analyzer Outputs
# ──────────────────────────────────────────────

SAMPLE_SQL_INJECTION_ANALYSIS = {
    "cve_id": "CVE-2024-00001",
    "cwe_id": "CWE-89",
    "vulnerability_type": "SQL Injection",
    "exploitable_in_context": True,
    "exploitability_reasoning": (
        "The user input from req.query.id on line 47 flows directly into a SQL query "
        "string via string concatenation. No parameterization or input validation exists."
    ),
    "risk_reassessment": "high",
    "fix_class": "parameterized_query",
    "auto_fixable": True,
    "fix_rationale": (
        "Replace string-concatenated SQL with parameterized query using ? placeholders."
    ),
    "suggested_fix_description": (
        'Change `db.get("SELECT * FROM users WHERE id = \'" + id + "\'")` '
        'to `db.get("SELECT * FROM users WHERE id = ?", [id])`'
    ),
    "affected_lines": {"start": 45, "end": 48},
    "dependency_bloat_flags": [
        {
            "package": "lodash@4.17.11",
            "issue": "Only _.merge used — replace with native spread",
            "savings": "~1.2MB reduction",
        }
    ],
    "estimated_energy_savings": "Remove 2 unused deps, save ~1.2MB, ~0.3ms/req",
    "confidence": 0.92,
}

SAMPLE_FALSE_POSITIVE = {
    "cve_id": "CVE-2024-00002",
    "cwe_id": "CWE-79",
    "vulnerability_type": "Cross-Site Scripting",
    "exploitable_in_context": False,
    "exploitability_reasoning": (
        "The output is rendered within a Content-Security-Policy frame that blocks "
        "inline script execution. The XSS vector is neutralized by the CSP."
    ),
    "risk_reassessment": "info",
    "fix_class": "output_encoding",
    "auto_fixable": False,
    "fix_rationale": "Not exploitable due to CSP. No fix required.",
    "suggested_fix_description": "",
    "affected_lines": {"start": 30, "end": 32},
    "dependency_bloat_flags": [],
    "estimated_energy_savings": "No significant savings identified",
    "confidence": 0.85,
}

VALID_FIX_CLASSES = [
    "input_validation",
    "parameterized_query",
    "output_encoding",
    "dependency_upgrade",
    "dependency_removal",
    "configuration_change",
    "access_control",
    "cryptographic_fix",
    "other",
]

VALID_RISK_LEVELS = ["critical", "high", "medium", "low", "info"]


# ──────────────────────────────────────────────
# Validation Functions
# ──────────────────────────────────────────────


def validate_analysis_output(analysis: dict) -> list[str]:
    """Validate an analyzer output dict. Returns list of error messages."""
    errors = []
    required_fields = [
        "cve_id",
        "cwe_id",
        "vulnerability_type",
        "exploitable_in_context",
        "risk_reassessment",
        "fix_class",
        "auto_fixable",
        "fix_rationale",
        "confidence",
    ]

    for field in required_fields:
        if field not in analysis:
            errors.append(f"Missing required field: {field}")

    if analysis.get("fix_class") not in VALID_FIX_CLASSES:
        errors.append(
            f"Invalid fix_class: {analysis.get('fix_class')}. "
            f"Must be one of {VALID_FIX_CLASSES}"
        )

    if analysis.get("risk_reassessment") not in VALID_RISK_LEVELS:
        errors.append(
            f"Invalid risk_reassessment: {analysis.get('risk_reassessment')}. "
            f"Must be one of {VALID_RISK_LEVELS}"
        )

    confidence = analysis.get("confidence", 0)
    if not (0.0 <= confidence <= 1.0):
        errors.append(f"Confidence must be between 0.0 and 1.0, got {confidence}")

    if not isinstance(analysis.get("exploitable_in_context"), bool):
        errors.append("exploitable_in_context must be a boolean")

    if not isinstance(analysis.get("auto_fixable"), bool):
        errors.append("auto_fixable must be a boolean")

    return errors


# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────


class TestAnalyzerOutputValidation:
    def test_valid_sql_injection_output(self):
        errors = validate_analysis_output(SAMPLE_SQL_INJECTION_ANALYSIS)
        assert errors == [], f"Validation errors: {errors}"

    def test_valid_false_positive_output(self):
        errors = validate_analysis_output(SAMPLE_FALSE_POSITIVE)
        assert errors == [], f"Validation errors: {errors}"

    def test_missing_required_field(self):
        incomplete = {"cve_id": "CVE-2024-00001"}
        errors = validate_analysis_output(incomplete)
        assert len(errors) > 0
        assert any("Missing required field" in e for e in errors)

    def test_invalid_fix_class(self):
        analysis = {**SAMPLE_SQL_INJECTION_ANALYSIS, "fix_class": "invalid_class"}
        errors = validate_analysis_output(analysis)
        assert any("Invalid fix_class" in e for e in errors)

    def test_invalid_risk_level(self):
        analysis = {**SAMPLE_SQL_INJECTION_ANALYSIS, "risk_reassessment": "extreme"}
        errors = validate_analysis_output(analysis)
        assert any("Invalid risk_reassessment" in e for e in errors)

    def test_invalid_confidence(self):
        analysis = {**SAMPLE_SQL_INJECTION_ANALYSIS, "confidence": 1.5}
        errors = validate_analysis_output(analysis)
        assert any("Confidence" in e for e in errors)


class TestAnalyzerOutputContent:
    def test_exploitable_vuln_has_fix_rationale(self):
        analysis = SAMPLE_SQL_INJECTION_ANALYSIS
        assert analysis["exploitable_in_context"] is True
        assert len(analysis["fix_rationale"]) > 10

    def test_false_positive_marked_not_exploitable(self):
        analysis = SAMPLE_FALSE_POSITIVE
        assert analysis["exploitable_in_context"] is False
        assert analysis["risk_reassessment"] == "info"

    def test_dependency_bloat_flags_structure(self):
        flags = SAMPLE_SQL_INJECTION_ANALYSIS["dependency_bloat_flags"]
        assert isinstance(flags, list)
        for flag in flags:
            assert "package" in flag
            assert "issue" in flag
            assert "savings" in flag

    def test_output_serializable_to_json(self):
        json_str = json.dumps(SAMPLE_SQL_INJECTION_ANALYSIS)
        parsed = json.loads(json_str)
        assert parsed["cve_id"] == "CVE-2024-00001"
