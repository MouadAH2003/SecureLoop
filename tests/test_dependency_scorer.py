"""Tests for tools/dependency_scorer.py."""

import json
from pathlib import Path

import pytest

from tools.dependency_scorer import DependencyScorer

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def scorer():
    return DependencyScorer()


def flags(report):
    return [(flag.package, flag.category) for flag in report.flags]


class TestPackageJson:
    def test_demo_app(self, scorer):
        content = (ROOT / "demo/vulnerable_app/package.json").read_text(encoding="utf-8")
        report = scorer.analyze_package_json(content)
        assert report.total_dependencies == 5
        assert flags(report) == [("lodash", "bloated"), ("lodash", "vulnerable")]
        assert report.health_score == 70
        assert "CVE-2020-8203" in report.flags[1].issue

    def test_healthy_project(self, scorer):
        report = scorer.analyze_package_json('{"dependencies": {"express": "^4.18.2"}}')
        assert report.health_score == 100
        assert report.flags == []
        assert report.estimated_energy_savings == "No significant savings identified"

    def test_reads_dev_dependencies(self, scorer):
        report = scorer.analyze_package_json('{"devDependencies": {"minimist": "1.2.5"}}')
        assert flags(report) == [("minimist", "vulnerable")]

    @pytest.mark.parametrize(
        ("spec", "is_vulnerable"),
        [
            ("1.2.5", True),
            ("^1.2.5", True),
            (">=1.2.0 <2.0.0", True),
            ("1.2.5-beta.1", True),
            ("1.2", True),
            ("1.2.6", False),
            ("1.10.0", False),  # 10 is above 2 as a number, not as text
            ("2", False),
            ("*", False),
            ("latest", False),
        ],
    )
    def test_compares_versions(self, scorer, spec, is_vulnerable):
        content = json.dumps({"dependencies": {"minimist": spec}})
        assert bool(scorer.analyze_package_json(content).flags) is is_vulnerable

    def test_score_never_goes_below_zero(self, scorer):
        names = ["lodash", "moment", "underscore", "jquery", "request", "bluebird", "minimist", "node-fetch"]
        content = json.dumps({"dependencies": dict.fromkeys(names, "0.1.0")})
        assert scorer.analyze_package_json(content).health_score == 0

    def test_flags_do_not_carry_over_between_files(self, scorer):
        scorer.analyze_package_json('{"dependencies": {"moment": "2.0.0"}}')
        assert scorer.analyze_package_json("{}").flags == []

    def test_unreadable_file_is_an_error(self, scorer):
        with pytest.raises(ValueError, match="Invalid package.json"):
            scorer.analyze_package_json("{not json")


class TestRequirementsTxt:
    def test_flags_vulnerable_versions(self, scorer):
        report = scorer.analyze_requirements_txt("PyYAML==5.3\nrequests==2.31.0\n")
        assert report.total_dependencies == 2
        assert flags(report) == [("pyyaml", "vulnerable")]
        assert report.health_score == 80
        assert "CVE-2020-14343" in report.recommendations[0]

    @pytest.mark.parametrize(
        "line",
        ["requests==2.30.0", "requests >= 2.30.0", "requests[socks]~=2.30.0", "Requests==2.30.0  # old"],
    )
    def test_reads_the_common_ways_to_write_a_line(self, scorer, line):
        assert flags(scorer.analyze_requirements_txt(line)) == [("requests", "vulnerable")]

    @pytest.mark.parametrize("line", ["requests", "requests<3", "requests==2.31.0"])
    def test_leaves_other_lines_alone(self, scorer, line):
        report = scorer.analyze_requirements_txt(line)
        assert report.total_dependencies == 1
        assert report.flags == []

    def test_skips_comments_and_options(self, scorer):
        report = scorer.analyze_requirements_txt("# tools\n\n-r base.txt\nflask==3.0.0\n")
        assert report.total_dependencies == 1

    def test_this_project(self, scorer):
        content = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        assert scorer.analyze_requirements_txt(content).flags == []
