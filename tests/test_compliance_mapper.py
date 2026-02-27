"""
Tests for the Compliance Mapper (compliance_engine.py).

Tests that the compliance engine correctly:
- Maps CWE IDs to OWASP Top 10 categories
- Maps CWE IDs to NIST 800-53 controls
- Maps CWE IDs to CIS Controls
- Handles unknown CWE IDs gracefully
- Builds accurate compliance summaries
"""

import os
import json
import pytest

# Adjust path for imports
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from tools.compliance_engine import ComplianceEngine, ComplianceResult


# ──────────────────────────────────────────────
# Fixtures
# ──────────────────────────────────────────────


@pytest.fixture
def engine():
    """Create a ComplianceEngine with the actual framework files."""
    frameworks_dir = os.path.join(
        os.path.dirname(__file__), '..', 'agents', 'compliance_mapper', 'frameworks'
    )
    return ComplianceEngine(frameworks_dir=frameworks_dir)


# ──────────────────────────────────────────────
# OWASP Mapping Tests
# ──────────────────────────────────────────────


class TestOWASPMapping:
    def test_sql_injection_maps_to_a03(self, engine):
        """CWE-89 (SQL Injection) should map to A03:2021-Injection."""
        result = engine.map_cwe("CWE-89")
        assert result.owasp is not None
        assert result.owasp.category_id == "A03"
        assert "Injection" in result.owasp.category_name

    def test_xss_maps_to_a03(self, engine):
        """CWE-79 (XSS) should also map to A03:2021-Injection."""
        result = engine.map_cwe("CWE-79")
        assert result.owasp is not None
        assert result.owasp.category_id == "A03"

    def test_broken_access_control(self, engine):
        """CWE-284 should map to A01:2021-Broken Access Control."""
        result = engine.map_cwe("CWE-284")
        assert result.owasp is not None
        assert result.owasp.category_id == "A01"

    def test_crypto_failure(self, engine):
        """CWE-327 should map to A02:2021-Cryptographic Failures."""
        result = engine.map_cwe("CWE-327")
        assert result.owasp is not None
        assert result.owasp.category_id == "A02"

    def test_vulnerable_component(self, engine):
        """CWE-1035 should map to A06:2021-Vulnerable Components."""
        result = engine.map_cwe("CWE-1035")
        assert result.owasp is not None
        assert result.owasp.category_id == "A06"


# ──────────────────────────────────────────────
# NIST Mapping Tests
# ──────────────────────────────────────────────


class TestNISTMapping:
    def test_sql_injection_maps_to_si10(self, engine):
        """CWE-89 should map to NIST SI-10 (Information Input Validation)."""
        result = engine.map_cwe("CWE-89")
        assert result.nist is not None
        assert result.nist.control_id == "SI-10"

    def test_auth_failure_maps_to_ia(self, engine):
        """CWE-287 should map to NIST IA (Identification and Authentication)."""
        result = engine.map_cwe("CWE-287")
        assert result.nist is not None
        assert result.nist.control_id.startswith("IA")

    def test_crypto_maps_to_sc(self, engine):
        """CWE-326 should map to NIST SC (System and Communications Protection)."""
        result = engine.map_cwe("CWE-326")
        assert result.nist is not None
        assert "SC" in result.nist.control_id


# ──────────────────────────────────────────────
# CWE Parsing Tests
# ──────────────────────────────────────────────


class TestCWEParsing:
    def test_parses_cwe_with_prefix(self, engine):
        result = engine.map_cwe("CWE-89")
        assert result.cwe_id == "CWE-89"

    def test_parses_cwe_without_prefix(self, engine):
        result = engine.map_cwe("89")
        assert result.cwe_id == "CWE-89"

    def test_parses_lowercase_prefix(self, engine):
        result = engine.map_cwe("cwe-89")
        assert result.cwe_id == "CWE-89"

    def test_handles_invalid_cwe(self, engine):
        result = engine.map_cwe("invalid")
        assert "Unable to map" in result.summary


# ──────────────────────────────────────────────
# Output Format Tests
# ──────────────────────────────────────────────


class TestOutputFormat:
    def test_to_dict_structure(self, engine):
        result = engine.map_cwe("CWE-89")
        d = result.to_dict()
        assert "cwe_id" in d
        assert "compliance_mappings" in d
        assert "compliance_summary" in d
        assert "owasp_top10" in d["compliance_mappings"]
        assert "nist_800_53" in d["compliance_mappings"]

    def test_to_json_is_valid(self, engine):
        result = engine.map_cwe("CWE-89")
        json_str = result.to_json()
        parsed = json.loads(json_str)
        assert parsed["cwe_id"] == "CWE-89"

    def test_summary_is_descriptive(self, engine):
        result = engine.map_cwe("CWE-89")
        assert len(result.summary) > 20
        assert "Injection" in result.summary or "SI-10" in result.summary
