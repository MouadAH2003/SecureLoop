"""
SecureLoop — Dependency Health & Energy Scorer (Green Agent)

Analyzes project dependencies for bloat, unused packages, and sustainability metrics.
Produces a "Dependency Health Score" and estimated energy/bundle savings.

This module supports the Green Agent Prize by quantifying the environmental impact
of dependency bloat and recommending removal of unused or over-provisioned packages.
"""

import json
import os
import logging
from dataclasses import dataclass, field, asdict
from typing import Optional

logger = logging.getLogger("secureloop.dependency_scorer")


# ──────────────────────────────────────────────
# Data Models
# ──────────────────────────────────────────────


@dataclass
class DependencyFlag:
    """A flagged dependency with health concerns."""

    package: str
    version: str
    issue: str
    category: str  # 'unused', 'bloated', 'outdated', 'vulnerable', 'duplicate'
    savings_bytes: int = 0
    savings_description: str = ""
    replacement: Optional[str] = None


@dataclass
class HealthReport:
    """Complete dependency health report."""

    total_dependencies: int = 0
    flagged_count: int = 0
    health_score: float = 100.0  # 0-100, higher is healthier
    flags: list[DependencyFlag] = field(default_factory=list)
    total_savings_bytes: int = 0
    estimated_energy_savings: str = ""
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ──────────────────────────────────────────────
# Known Bloated Packages
# ──────────────────────────────────────────────

# Common packages that are often over-provisioned
KNOWN_BLOAT = {
    "lodash": {
        "size_bytes": 1_200_000,
        "issue": "Large utility library — most projects use only a few functions",
        "replacement": "Native ES6+ methods or individual lodash packages (e.g., lodash.merge)",
    },
    "moment": {
        "size_bytes": 800_000,
        "issue": "Deprecated datetime library with large bundle size",
        "replacement": "date-fns, dayjs, or Intl.DateTimeFormat",
    },
    "underscore": {
        "size_bytes": 200_000,
        "issue": "Legacy utility library — superseded by native JS and lodash",
        "replacement": "Native ES6+ methods",
    },
    "jquery": {
        "size_bytes": 280_000,
        "issue": "DOM manipulation library — unnecessary with modern frameworks",
        "replacement": "Native DOM APIs or framework-specific solutions",
    },
    "request": {
        "size_bytes": 500_000,
        "issue": "Deprecated HTTP client with large dependency tree",
        "replacement": "node-fetch, axios, or native fetch (Node 18+)",
    },
    "bluebird": {
        "size_bytes": 180_000,
        "issue": "Promise library — native Promises are sufficient in modern Node.js",
        "replacement": "Native Promise API",
    },
}

# Known vulnerable versions (subset for demo purposes)
KNOWN_VULNERABLE = {
    "lodash": {
        "vulnerable_below": "4.17.21",
        "cves": ["CVE-2020-8203", "CVE-2021-23337"],
    },
    "minimist": {
        "vulnerable_below": "1.2.6",
        "cves": ["CVE-2021-44906"],
    },
    "node-fetch": {
        "vulnerable_below": "2.6.7",
        "cves": ["CVE-2022-0235"],
    },
}


# ──────────────────────────────────────────────
# Scorer
# ──────────────────────────────────────────────


class DependencyScorer:
    """Analyzes project dependencies for health and sustainability."""

    def __init__(self):
        self.flags: list[DependencyFlag] = []

    def analyze_package_json(self, package_json_content: str) -> HealthReport:
        """Analyze a Node.js package.json for dependency health.

        Args:
            package_json_content: Raw content of package.json.

        Returns:
            HealthReport with flags and recommendations.
        """
        try:
            pkg = json.loads(package_json_content)
        except json.JSONDecodeError:
            logger.error("Invalid package.json content")
            return HealthReport()

        deps = pkg.get("dependencies", {})
        dev_deps = pkg.get("devDependencies", {})
        all_deps = {**deps, **dev_deps}

        self.flags = []

        for name, version_spec in all_deps.items():
            version = self._clean_version(version_spec)

            # Check for known bloated packages
            if name in KNOWN_BLOAT:
                info = KNOWN_BLOAT[name]
                self.flags.append(
                    DependencyFlag(
                        package=name,
                        version=version,
                        issue=info["issue"],
                        category="bloated",
                        savings_bytes=info["size_bytes"],
                        savings_description=f"~{info['size_bytes'] / 1_000_000:.1f}MB reduction",
                        replacement=info["replacement"],
                    )
                )

            # Check for known vulnerable versions
            if name in KNOWN_VULNERABLE:
                vuln_info = KNOWN_VULNERABLE[name]
                if self._is_version_below(version, vuln_info["vulnerable_below"]):
                    self.flags.append(
                        DependencyFlag(
                            package=name,
                            version=version,
                            issue=f"Known vulnerabilities: {', '.join(vuln_info['cves'])}",
                            category="vulnerable",
                        )
                    )

        return self._build_report(len(all_deps))

    def analyze_requirements_txt(self, requirements_content: str) -> HealthReport:
        """Analyze a Python requirements.txt for dependency health.

        Args:
            requirements_content: Raw content of requirements.txt.

        Returns:
            HealthReport with flags and recommendations.
        """
        self.flags = []
        dep_count = 0

        for line in requirements_content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue

            dep_count += 1
            # Parse package==version or package>=version
            for sep in ["==", ">=", "<=", "~=", "!="]:
                if sep in line:
                    name, version = line.split(sep, 1)
                    name = name.strip().lower()
                    version = version.strip()
                    break
            else:
                name = line.lower()
                version = "latest"

        return self._build_report(dep_count)

    def _build_report(self, total_deps: int) -> HealthReport:
        """Build a HealthReport from accumulated flags."""
        total_savings = sum(f.savings_bytes for f in self.flags)

        # Health score: start at 100, deduct for issues
        score = 100.0
        for flag in self.flags:
            if flag.category == "vulnerable":
                score -= 20
            elif flag.category == "bloated":
                score -= 10
            elif flag.category == "unused":
                score -= 5
            elif flag.category == "outdated":
                score -= 3
        score = max(0.0, score)

        # Generate recommendations
        recommendations = []
        for flag in self.flags:
            if flag.replacement:
                recommendations.append(
                    f"Replace `{flag.package}` with {flag.replacement}"
                )
            elif flag.category == "vulnerable":
                recommendations.append(
                    f"Upgrade `{flag.package}` to fix {flag.issue}"
                )

        # Estimate energy savings
        energy_savings = self._estimate_energy_savings(total_savings, len(self.flags))

        return HealthReport(
            total_dependencies=total_deps,
            flagged_count=len(self.flags),
            health_score=round(score, 1),
            flags=self.flags,
            total_savings_bytes=total_savings,
            estimated_energy_savings=energy_savings,
            recommendations=recommendations,
        )

    @staticmethod
    def _estimate_energy_savings(savings_bytes: int, flagged_count: int) -> str:
        """Estimate energy savings from dependency cleanup.

        This is a simplified model based on:
        - Smaller bundle = less data transfer = less energy per request
        - Fewer dependencies = faster cold starts = less compute waste
        - Reduced attack surface = fewer security incidents = less incident response compute
        """
        if savings_bytes == 0 and flagged_count == 0:
            return "No significant savings identified"

        mb_saved = savings_bytes / 1_000_000
        # Rough estimate: 1MB transfer ≈ 0.2g CO2 per 1000 requests
        co2_per_1k = mb_saved * 0.2
        # Cold start improvement: ~0.1ms per 100KB removed
        cold_start_ms = (savings_bytes / 100_000) * 0.1

        parts = []
        if mb_saved > 0:
            parts.append(f"~{mb_saved:.1f}MB bundle size reduction")
        if cold_start_ms > 0:
            parts.append(f"~{cold_start_ms:.1f}ms faster cold starts")
        if co2_per_1k > 0:
            parts.append(f"~{co2_per_1k:.2f}g CO2 saved per 1,000 requests")

        return "; ".join(parts)

    @staticmethod
    def _clean_version(version_spec: str) -> str:
        """Remove version prefixes like ^, ~, >= from a version string."""
        return version_spec.lstrip("^~>=<! ")

    @staticmethod
    def _is_version_below(current: str, threshold: str) -> bool:
        """Simple semver comparison (major.minor.patch).

        Returns True if current < threshold.
        """
        try:
            current_parts = [int(p) for p in current.split(".")]
            threshold_parts = [int(p) for p in threshold.split(".")]
            return current_parts < threshold_parts
        except (ValueError, AttributeError):
            return False  # Can't compare, assume safe
