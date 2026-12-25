"""Tests for the demo: its scenarios, the web page and the terminal version."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

import dashboard
from demo import scenarios
from demo.scenarios import DISCLAIMER, load_scenarios

ROOT = Path(__file__).resolve().parent.parent
FINDINGS = load_scenarios()
FIXED = [finding for finding in FINDINGS if finding["is_exploitable"]]


def ids(findings):
    return [finding["id"] for finding in findings]


@pytest.mark.parametrize("finding", FIXED, ids=ids(FIXED))
def test_patch_applies_to_the_demo_app(finding):
    result = subprocess.run(
        ["git", "apply", "--check", "-"],
        input=finding["fix"]["fix_diff"].encode(),
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()


def test_line_numbers_point_at_the_code():
    for finding in FIXED:
        lines = (ROOT / finding["file"]).read_text(encoding="utf-8").splitlines()
        assert finding["snippet"] in lines[finding["line"] - 1]


def test_values_come_from_the_tools():
    controls = [
        finding["compliance"]["compliance_mappings"]["owasp_top10"]["category_id"]
        for finding in FIXED
    ]
    assert controls == ["A03", "A03", "A06"]
    assert [finding["risk_score"] for finding in FIXED] == [4, 3, 3]
    assert FIXED[2]["dependency_health"] == "Dependency score: 70/100 before, 90/100 after."


def test_false_positive_stops_after_the_analyzer():
    (finding,) = [finding for finding in FINDINGS if not finding["is_exploitable"]]
    assert "fix" not in finding
    assert "mr_description" not in finding


def test_a_sample_answer_in_the_wrong_format_is_refused(monkeypatch):
    broken = {**scenarios.SCENARIOS[0], "analysis": {"exploitable_in_context": True}}
    monkeypatch.setattr(scenarios, "SCENARIOS", [broken])
    with pytest.raises(ValueError, match="Missing required field"):
        load_scenarios()


def test_web_page_says_it_is_simulated():
    response = dashboard.app.test_client().get("/")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    assert DISCLAIMER in page
    assert "Active</span>" not in page
    for finding in FINDINGS:
        assert finding["title"] in page


def test_api_returns_the_findings():
    response = dashboard.app.test_client().get("/api/findings")
    assert ids(response.get_json()) == ids(FINDINGS)


def test_terminal_version_runs_every_scenario():
    result = subprocess.run(
        [sys.executable, "demo_runner.py", "--all", "--no-delay"],
        cwd=ROOT,
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8", "COLUMNS": "200"},
    )
    assert result.returncode == 0, result.stderr
    assert "sample data" in result.stdout
    assert result.stdout.count("would open a merge request") == len(FIXED)
    assert result.stdout.count("the flow stops here") == 1
