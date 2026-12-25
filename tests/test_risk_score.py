"""Tests for the deployment risk score used by the MR Creator step."""

import json
import re
from pathlib import Path

import pytest
import yaml

from tools.agent_outputs import calculate_risk_score

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    ("severity", "confidence", "auto_fixable", "files", "expected"),
    [
        ("info", 1.0, True, 1, 1),  # the lowest score is 1, not 0
        ("low", 1.0, True, 1, 1),
        ("high", 1.0, True, 1, 3),
        ("critical", 1.0, True, 1, 4),
        ("high", 0.0, True, 1, 6),  # no confidence adds 3
        ("high", 1.0, False, 1, 5),  # work left for a person adds 2
        ("high", 1.0, True, 2, 4),  # each extra file adds 1
        ("high", 1.0, True, 9, 5),  # but never more than 2
        ("high", 1.0, True, 0, 3),
        ("critical", 0.0, False, 5, 10),  # 11 points, capped at 10
    ],
)
def test_score(severity, confidence, auto_fixable, files, expected):
    assert calculate_risk_score(severity, confidence, auto_fixable, files) == expected


def test_severity_ignores_case():
    assert calculate_risk_score("CRITICAL", 1.0, True, 1) == 4


def test_unknown_severity_counts_as_medium():
    assert calculate_risk_score("unknown", 1.0, True, 1) == calculate_risk_score(
        "medium", 1.0, True, 1
    )


def test_matches_the_example_in_the_mr_creator_prompt():
    """The prompt's example is a high severity, one-file, automatic fix."""
    agent = yaml.safe_load((ROOT / "agents/mr_creator/agent.yaml").read_text(encoding="utf-8"))
    example = json.loads(
        re.search(r"```json\n(.*?)```", agent["instructions"], re.DOTALL).group(1)
    )
    assert "severity::high" in example["labels"]
    assert calculate_risk_score("high", 0.92, True, 1) == example["risk_score"]
