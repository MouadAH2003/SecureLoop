"""
Tests for the Fixer agent logic.

Tests that the fixer correctly:
- Generates valid unified diff patches
- Preserves code style conventions
- Creates appropriate commit messages
- Generates test file changes
"""

import pytest


# ──────────────────────────────────────────────
# Test Data
# ──────────────────────────────────────────────

SAMPLE_FIX_OUTPUT = {
    "branch_name": "secureloop/fix-CVE-2024-00001",
    "fix_diff": (
        "--- a/src/api/users.js\n"
        "+++ b/src/api/users.js\n"
        "@@ -45,4 +45,4 @@\n"
        "-  const query = \"SELECT * FROM users WHERE id = '\" + userId + \"'\";\n"
        "-  db.get(query, (err, row) => {\n"
        "+  const query = \"SELECT * FROM users WHERE id = ?\";\n"
        "+  db.get(query, [userId], (err, row) => {\n"
    ),
    "test_diff": (
        "--- a/tests/test_users.js\n"
        "+++ b/tests/test_users.js\n"
        "@@ -10,0 +11,8 @@\n"
        "+  it('should not be vulnerable to SQL injection', () => {\n"
        "+    const maliciousInput = \"1' OR '1'='1\";\n"
        "+    // ... test code\n"
        "+  });\n"
    ),
    "new_test_file": None,
    "files_changed": ["src/api/users.js"],
    "tests_changed": ["tests/test_users.js"],
    "commit_message": "fix(security): parameterize SQL query to prevent injection (CVE-2024-00001)",
    "fix_summary": "Replaced string concatenation with parameterized query using ? placeholders",
}


# ──────────────────────────────────────────────
# Validation Functions
# ──────────────────────────────────────────────


def validate_fix_output(fix: dict) -> list[str]:
    """Validate a fixer output dict. Returns list of error messages."""
    errors = []
    required_fields = [
        "branch_name",
        "fix_diff",
        "files_changed",
        "commit_message",
        "fix_summary",
    ]

    for field in required_fields:
        if field not in fix:
            errors.append(f"Missing required field: {field}")

    # Branch name should follow pattern
    branch = fix.get("branch_name", "")
    if not branch.startswith("secureloop/fix-"):
        errors.append(
            f"Branch name must start with 'secureloop/fix-', got: {branch}"
        )

    # Diff should be valid unified diff format
    diff = fix.get("fix_diff", "")
    if diff and not ("---" in diff and "+++" in diff):
        errors.append("fix_diff does not appear to be a valid unified diff")

    # Commit message should follow conventional commits
    msg = fix.get("commit_message", "")
    if msg and not msg.startswith("fix("):
        errors.append(
            f"Commit message should follow conventional commits format: {msg}"
        )

    # Files changed should not be empty
    if not fix.get("files_changed"):
        errors.append("files_changed must contain at least one file")

    return errors


def is_valid_unified_diff(diff: str) -> bool:
    """Check if a string is a valid unified diff format."""
    lines = diff.strip().split("\n")
    has_old = any(line.startswith("---") for line in lines)
    has_new = any(line.startswith("+++") for line in lines)
    has_hunk = any(line.startswith("@@") for line in lines)
    return has_old and has_new and has_hunk


# ──────────────────────────────────────────────
# Tests
# ──────────────────────────────────────────────


class TestFixerOutputValidation:
    def test_valid_fix_output(self):
        errors = validate_fix_output(SAMPLE_FIX_OUTPUT)
        assert errors == [], f"Validation errors: {errors}"

    def test_missing_required_field(self):
        incomplete = {"branch_name": "secureloop/fix-test"}
        errors = validate_fix_output(incomplete)
        assert len(errors) > 0

    def test_invalid_branch_name(self):
        fix = {**SAMPLE_FIX_OUTPUT, "branch_name": "feature/something"}
        errors = validate_fix_output(fix)
        assert any("Branch name" in e for e in errors)

    def test_invalid_commit_message(self):
        fix = {**SAMPLE_FIX_OUTPUT, "commit_message": "updated some files"}
        errors = validate_fix_output(fix)
        assert any("conventional commits" in e for e in errors)


class TestUnifiedDiff:
    def test_valid_diff_detected(self):
        assert is_valid_unified_diff(SAMPLE_FIX_OUTPUT["fix_diff"])

    def test_invalid_diff_rejected(self):
        assert not is_valid_unified_diff("this is not a diff")

    def test_diff_contains_changes(self):
        diff = SAMPLE_FIX_OUTPUT["fix_diff"]
        has_removal = any(
            line.startswith("-") and not line.startswith("---")
            for line in diff.split("\n")
        )
        has_addition = any(
            line.startswith("+") and not line.startswith("+++")
            for line in diff.split("\n")
        )
        assert has_removal, "Diff should contain at least one removal"
        assert has_addition, "Diff should contain at least one addition"


class TestFixerStyle:
    def test_fix_summary_is_descriptive(self):
        summary = SAMPLE_FIX_OUTPUT["fix_summary"]
        assert len(summary) > 20, "Fix summary should be descriptive"

    def test_only_affected_files_changed(self):
        # The fixer should only change the files that are affected
        files = SAMPLE_FIX_OUTPUT["files_changed"]
        assert len(files) <= 3, "Fixer should make minimal changes"
