"""
Tests for the Analyzer's output format (tools/agent_outputs.py) and for the
prompt files that describe that format to the model.
"""

import json
import re
from pathlib import Path

import pytest

from tools.agent_outputs import ANALYSIS_FIELDS, FIX_CLASSES, SEVERITY_POINTS, validate_analysis

ROOT = Path(__file__).resolve().parent.parent
PROMPT = (ROOT / "agents/analyzer/system_prompt.md").read_text(encoding="utf-8")


@pytest.fixture
def analysis():
    """The example answer that the Analyzer's prompt shows the model."""
    return json.loads(re.search(r"```json\n(.*?)```", PROMPT, re.DOTALL).group(1))


def test_example_in_prompt_is_valid(analysis):
    assert validate_analysis(analysis) == []


def test_prompt_lists_the_accepted_fix_classes():
    section = PROMPT.split("### Step 3")[1].split("### Step 4")[0]
    assert re.findall(r"^- `(\w+)`", section, re.MULTILINE) == list(FIX_CLASSES)


def test_prompt_lists_the_accepted_risk_levels():
    section = PROMPT.split("### Step 5")[1].split("### Step 6")[0]
    assert re.findall(r"^- `(\w+)`", section, re.MULTILINE) == list(SEVERITY_POINTS)


@pytest.mark.parametrize("name", ANALYSIS_FIELDS)
def test_reports_each_missing_field(analysis, name):
    del analysis[name]
    assert validate_analysis(analysis) == [f"Missing required field: {name}"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("fix_class", "rewrite_everything"),
        ("risk_reassessment", "extreme"),
        ("exploitable_in_context", "yes"),
        ("auto_fixable", 1),
        ("confidence", 1.5),
        ("confidence", -0.1),
        ("confidence", "high"),
        ("confidence", True),
    ],
)
def test_rejects_wrong_values(analysis, name, value):
    analysis[name] = value
    errors = validate_analysis(analysis)
    assert len(errors) == 1
    assert name in errors[0]
