"""
Tests for the Fixer's output format (tools/agent_outputs.py) and for the prompt
file that describes that format to the model.
"""

import json
import re
from pathlib import Path

import pytest
import yaml

from tools.agent_outputs import FIX_FIELDS, is_unified_diff, validate_fix

ROOT = Path(__file__).resolve().parent.parent
DIFF = """--- a/app.js
+++ b/app.js
@@ -1 +1 @@
-old
+new
"""


@pytest.fixture
def fix():
    """The example answer that the Fixer's prompt shows the model."""
    agent = yaml.safe_load((ROOT / "agents/fixer/agent.yaml").read_text(encoding="utf-8"))
    example = re.search(r"```json\n(.*?)```", agent["instructions"], re.DOTALL).group(1)
    return json.loads(example)


def test_example_in_prompt_is_valid(fix):
    assert validate_fix(fix) == []


@pytest.mark.parametrize("name", FIX_FIELDS)
def test_reports_each_missing_field(fix, name):
    del fix[name]
    assert validate_fix(fix) == [f"Missing required field: {name}"]


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("branch_name", "feature/something", "Branch name"),
        ("commit_message", "updated some files", "Commit message"),
        ("files_changed", [], "files_changed"),
        ("fix_diff", "", "unified diff"),
        ("fix_diff", "replace line 4", "unified diff"),
    ],
)
def test_rejects_wrong_values(fix, name, value, message):
    fix[name] = value
    errors = validate_fix(fix)
    assert len(errors) == 1
    assert message in errors[0]


def test_accepts_a_unified_diff():
    assert is_unified_diff(DIFF)


@pytest.mark.parametrize("missing", ["--- a/app.js\n", "+++ b/app.js\n", "@@ -1 +1 @@\n"])
def test_a_diff_needs_both_file_headers_and_a_hunk(missing):
    assert not is_unified_diff(DIFF.replace(missing, ""))


def test_a_diff_needs_its_parts_in_order():
    assert not is_unified_diff("@@ -1 +1 @@\n+++ b/app.js\n--- a/app.js\n")
