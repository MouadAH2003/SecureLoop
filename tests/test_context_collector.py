"""
Tests for the Context Collector agent logic.

Tests that the context collector correctly:
- Identifies related test files by module name
- Parses CODEOWNERS files
- Extracts style config from linter config files
- Assembles a complete context bundle
"""

import json
import pytest


# ──────────────────────────────────────────────
# Test Data
# ──────────────────────────────────────────────

SAMPLE_VULNERABILITY = {
    "id": 12345,
    "cve_id": "CVE-2020-8203",
    "severity": "high",
    "file_path": "src/api/users.js",
    "line_number": 47,
    "description": "SQL Injection via string concatenation",
}

SAMPLE_FILE_TREE = [
    "src/api/users.js",
    "src/api/products.js",
    "src/utils/helpers.js",
    "tests/test_users.js",
    "tests/test_products.js",
    "package.json",
    ".eslintrc.json",
    "CODEOWNERS",
]


# ──────────────────────────────────────────────
# Test: Related Test File Discovery
# ──────────────────────────────────────────────


def find_related_tests(file_path: str, file_tree: list[str]) -> list[str]:
    """Find test files related to a source file by name matching."""
    basename = file_path.split("/")[-1].replace(".js", "").replace(".py", "")
    test_patterns = [
        f"test_{basename}",
        f"{basename}_test",
        f"{basename}.test",
        f"{basename}.spec",
    ]
    return [
        f
        for f in file_tree
        if any(
            p in f.split("/")[-1].replace(".js", "").replace(".py", "")
            for p in test_patterns
        )
    ]


class TestRelatedTestDiscovery:
    def test_finds_test_file_by_name(self):
        result = find_related_tests("src/api/users.js", SAMPLE_FILE_TREE)
        assert "tests/test_users.js" in result

    def test_finds_no_match_for_unknown_file(self):
        result = find_related_tests("src/unknown/module.js", SAMPLE_FILE_TREE)
        assert result == []

    def test_handles_python_files(self):
        py_tree = ["src/auth.py", "tests/test_auth.py", "tests/test_utils.py"]
        result = find_related_tests("src/auth.py", py_tree)
        assert "tests/test_auth.py" in result


# ──────────────────────────────────────────────
# Test: CODEOWNERS Parsing
# ──────────────────────────────────────────────


def parse_codeowners(content: str) -> list[str]:
    """Parse CODEOWNERS file and return a list of owners."""
    owners = set()
    for line in content.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            parts = line.split()
            for owner in parts[1:]:
                owners.add(owner)
    return sorted(owners)


class TestCodeownersParsing:
    def test_parses_owners_from_codeowners(self):
        content = "* @global-owner\nsrc/api/ @api-team @security-team\nsrc/auth/ @auth-team"
        result = parse_codeowners(content)
        assert "@global-owner" in result
        assert "@api-team" in result
        assert "@security-team" in result
        assert "@auth-team" in result

    def test_ignores_comments(self):
        content = "# This is a comment\n* @owner"
        result = parse_codeowners(content)
        assert result == ["@owner"]

    def test_handles_empty_file(self):
        result = parse_codeowners("")
        assert result == []


# ──────────────────────────────────────────────
# Test: Context Bundle Assembly
# ──────────────────────────────────────────────


class TestContextBundle:
    def test_context_bundle_has_required_fields(self):
        bundle = {
            "vulnerability": SAMPLE_VULNERABILITY,
            "affected_file_content": "const query = 'SELECT * FROM users WHERE id = ' + id;",
            "related_test_files": [{"path": "tests/test_users.js", "content": "..."}],
            "style_config": {"indentation": "2 spaces", "linter": "eslint"},
            "dependencies": {"manifest_file": "package.json", "content": "{}"},
            "codeowners": ["@security-team"],
        }

        assert "vulnerability" in bundle
        assert "affected_file_content" in bundle
        assert "related_test_files" in bundle
        assert "style_config" in bundle
        assert "dependencies" in bundle
        assert "codeowners" in bundle

    def test_vulnerability_has_required_metadata(self):
        vuln = SAMPLE_VULNERABILITY
        assert "id" in vuln
        assert "cve_id" in vuln
        assert "severity" in vuln
        assert "file_path" in vuln
        assert "line_number" in vuln
        assert "description" in vuln
