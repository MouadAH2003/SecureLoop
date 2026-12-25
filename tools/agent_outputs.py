"""
SecureLoop — Agent Output Checks

The Analyzer and Fixer agents answer in JSON. These functions check that an
answer follows the format their prompts ask for, and compute the deployment
risk score that goes in the merge request.
"""

FIX_CLASSES = (
    "input_validation",
    "parameterized_query",
    "output_encoding",
    "dependency_upgrade",
    "dependency_removal",
    "configuration_change",
    "access_control",
    "cryptographic_fix",
    "other",
)

# Risk levels, with the points each one adds to the deployment risk score.
SEVERITY_POINTS = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

ANALYSIS_FIELDS = (
    "cve_id",
    "cwe_id",
    "vulnerability_type",
    "exploitable_in_context",
    "risk_reassessment",
    "fix_class",
    "auto_fixable",
    "fix_rationale",
    "confidence",
)

FIX_FIELDS = (
    "branch_name",
    "fix_diff",
    "files_changed",
    "commit_message",
    "fix_summary",
)


def validate_analysis(analysis: dict) -> list[str]:
    """Check an Analyzer answer. Returns a list of problems, empty if valid."""
    errors = [
        f"Missing required field: {name}"
        for name in ANALYSIS_FIELDS
        if name not in analysis
    ]

    if "fix_class" in analysis and analysis["fix_class"] not in FIX_CLASSES:
        errors.append(f"Invalid fix_class: {analysis['fix_class']}")

    if (
        "risk_reassessment" in analysis
        and analysis["risk_reassessment"] not in SEVERITY_POINTS
    ):
        errors.append(f"Invalid risk_reassessment: {analysis['risk_reassessment']}")

    for name in ("exploitable_in_context", "auto_fixable"):
        if name in analysis and not isinstance(analysis[name], bool):
            errors.append(f"{name} must be true or false")

    if "confidence" in analysis:
        confidence = analysis["confidence"]
        is_number = isinstance(confidence, (int, float)) and not isinstance(
            confidence, bool
        )
        if not is_number or not 0.0 <= confidence <= 1.0:
            errors.append(f"confidence must be from 0.0 to 1.0, got {confidence!r}")

    return errors


def validate_fix(fix: dict) -> list[str]:
    """Check a Fixer answer. Returns a list of problems, empty if valid."""
    errors = [f"Missing required field: {name}" for name in FIX_FIELDS if name not in fix]

    if "branch_name" in fix and not fix["branch_name"].startswith("secureloop/fix-"):
        errors.append(f"Branch name must start with 'secureloop/fix-': {fix['branch_name']}")

    if "fix_diff" in fix and not is_unified_diff(fix["fix_diff"]):
        errors.append("fix_diff is not a unified diff")

    if "commit_message" in fix and not fix["commit_message"].startswith("fix("):
        errors.append(f"Commit message must start with 'fix(': {fix['commit_message']}")

    if "files_changed" in fix and not fix["files_changed"]:
        errors.append("files_changed must name at least one file")

    return errors


def is_unified_diff(diff: str) -> bool:
    """Tell whether text has the parts of a unified diff, in the right order."""
    lines = iter(diff.splitlines())
    # Each any() continues from where the previous one stopped.
    return (
        any(line.startswith("--- ") for line in lines)
        and any(line.startswith("+++ ") for line in lines)
        and any(line.startswith("@@ ") for line in lines)
    )


def calculate_risk_score(
    severity: str,
    confidence: float,
    auto_fixable: bool,
    files_changed_count: int,
) -> int:
    """Calculate the deployment risk score of a fix.

    severity points + (1 - confidence) * 3 + 2 if a person must finish the fix
    + 1 for each extra file changed, up to 2.

    Args:
        severity: Vulnerability severity. Unknown levels count as medium.
        confidence: Analyzer confidence, from 0.0 to 1.0.
        auto_fixable: Whether the Analyzer marked the fix as safe to automate.
        files_changed_count: Number of files the fix changes.

    Returns:
        Risk score from 1 (low) to 10 (high).
    """
    score = SEVERITY_POINTS.get(severity.lower(), SEVERITY_POINTS["medium"])
    score += (1 - confidence) * 3
    score += 0 if auto_fixable else 2
    score += min(max(files_changed_count - 1, 0), 2)
    return max(1, min(10, round(score)))
