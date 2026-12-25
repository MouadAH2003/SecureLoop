"""
SecureLoop — Compliance Engine

Maps CVE/CWE identifiers to compliance frameworks (OWASP Top 10, NIST 800-53).
Used by the Compliance Mapper agent to generate compliance coverage tables
for merge request descriptions.
"""

import json
import os
import logging
from dataclasses import dataclass, asdict
from typing import Optional

logger = logging.getLogger("secureloop.compliance_engine")


# ──────────────────────────────────────────────
# Data Models
# ──────────────────────────────────────────────


@dataclass
class OWASPMapping:
    """OWASP Top 10 mapping result."""

    category_id: str
    category_name: str
    description: str
    status: str = "addressed"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NISTMapping:
    """NIST 800-53 mapping result."""

    control_family: str
    control_id: str
    control_name: str
    status: str = "addressed"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ComplianceResult:
    """Complete compliance mapping result."""

    cwe_id: str
    owasp: Optional[OWASPMapping] = None
    nist: Optional[NISTMapping] = None
    cis_control_id: Optional[str] = None
    cis_control_name: Optional[str] = None
    summary: str = ""

    def to_dict(self) -> dict:
        result = {
            "cwe_id": self.cwe_id,
            "compliance_mappings": {
                "owasp_top10": self.owasp.to_dict() if self.owasp else None,
                "nist_800_53": self.nist.to_dict() if self.nist else None,
                "cis_controls": {
                    "control_id": self.cis_control_id,
                    "control_name": self.cis_control_name,
                    "status": "addressed",
                }
                if self.cis_control_id
                else None,
            },
            "compliance_summary": self.summary,
        }
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ──────────────────────────────────────────────
# CWE to CIS Controls Mapping (subset)
# ──────────────────────────────────────────────

CWE_TO_CIS = {
    # Injection-related
    89: ("16.2", "Establish and Maintain a Process to Accept and Address Software Vulnerabilities"),
    79: ("16.2", "Establish and Maintain a Process to Accept and Address Software Vulnerabilities"),
    78: ("16.2", "Establish and Maintain a Process to Accept and Address Software Vulnerabilities"),
    77: ("16.2", "Establish and Maintain a Process to Accept and Address Software Vulnerabilities"),
    94: ("16.2", "Establish and Maintain a Process to Accept and Address Software Vulnerabilities"),
    # Access control
    284: ("6.1", "Establish an Access Granting Process"),
    285: ("6.1", "Establish an Access Granting Process"),
    862: ("6.2", "Establish an Access Revoking Process"),
    863: ("6.1", "Establish an Access Granting Process"),
    # Cryptographic
    326: ("3.10", "Encrypt Sensitive Data in Transit"),
    327: ("3.10", "Encrypt Sensitive Data in Transit"),
    328: ("3.10", "Encrypt Sensitive Data in Transit"),
    # Authentication
    287: ("6.3", "Require MFA for Externally-Exposed Applications"),
    306: ("6.3", "Require MFA for Externally-Exposed Applications"),
    # Vulnerable components
    1035: ("2.2", "Ensure Authorized Software is Currently Supported"),
    1104: ("2.2", "Ensure Authorized Software is Currently Supported"),
    # Logging
    778: ("8.2", "Collect Audit Logs"),
    117: ("8.2", "Collect Audit Logs"),
    # SSRF
    918: ("13.4", "Perform Traffic Filtering Between Network Segments"),
}


# ──────────────────────────────────────────────
# Compliance Engine
# ──────────────────────────────────────────────


class ComplianceEngine:
    """Maps CWE identifiers to compliance framework controls."""

    def __init__(self, frameworks_dir: Optional[str] = None):
        """Initialize with framework mapping files.

        Args:
            frameworks_dir: Path to the directory containing framework JSON files.
                Defaults to agents/compliance_mapper/frameworks/ relative to project root.
        """
        if frameworks_dir is None:
            # Default path relative to the tools/ directory
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            frameworks_dir = os.path.join(
                base, "agents", "compliance_mapper", "frameworks"
            )

        self.owasp_data = self._load_json(
            os.path.join(frameworks_dir, "owasp_top10.json")
        )
        self.nist_data = self._load_json(
            os.path.join(frameworks_dir, "nist_800_53.json")
        )

        # Build reverse CWE → OWASP lookup
        self._cwe_to_owasp: dict[int, dict] = {}
        if self.owasp_data:
            for category in self.owasp_data.get("categories", []):
                for cwe in category.get("cwes", []):
                    self._cwe_to_owasp[cwe] = {
                        "id": category["id"],
                        "name": category["name"],
                        "description": category["description"],
                    }

        # Build reverse CWE → NIST lookup
        self._cwe_to_nist: dict[int, dict] = {}
        if self.nist_data:
            for family in self.nist_data.get("control_families", []):
                for control in family.get("controls", []):
                    for cwe in control.get("cwes", []):
                        self._cwe_to_nist[cwe] = {
                            "family_id": family["id"],
                            "family_name": family["name"],
                            "control_id": control["id"],
                            "control_name": control["name"],
                        }

        logger.info(
            "Loaded compliance mappings: %d OWASP CWEs, %d NIST CWEs",
            len(self._cwe_to_owasp),
            len(self._cwe_to_nist),
        )

    def map_cwe(self, cwe_id: str) -> ComplianceResult:
        """Map a CWE identifier to all compliance frameworks.

        Args:
            cwe_id: CWE identifier string (e.g., 'CWE-89' or '89').

        Returns:
            ComplianceResult with mappings to OWASP, NIST, and CIS.
        """
        # Parse CWE number
        cwe_num = self._parse_cwe_number(cwe_id)
        if cwe_num is None:
            logger.warning("Could not parse CWE ID: %s", cwe_id)
            return ComplianceResult(cwe_id=cwe_id, summary="Unable to map — invalid CWE ID")

        result = ComplianceResult(cwe_id=f"CWE-{cwe_num}")

        # OWASP mapping
        if cwe_num in self._cwe_to_owasp:
            owasp = self._cwe_to_owasp[cwe_num]
            result.owasp = OWASPMapping(
                category_id=owasp["id"],
                category_name=owasp["name"],
                description=owasp["description"],
            )

        # NIST mapping
        if cwe_num in self._cwe_to_nist:
            nist = self._cwe_to_nist[cwe_num]
            result.nist = NISTMapping(
                control_family=f"{nist['family_id']} - {nist['family_name']}",
                control_id=nist["control_id"],
                control_name=nist["control_name"],
            )

        # CIS Controls mapping
        if cwe_num in CWE_TO_CIS:
            cis_id, cis_name = CWE_TO_CIS[cwe_num]
            result.cis_control_id = cis_id
            result.cis_control_name = cis_name

        # Build summary
        result.summary = self._build_summary(result)

        return result

    def map_cve_to_cwe(self, cve_id: str) -> Optional[str]:
        """Look up CWE for a CVE identifier.

        Note: In production, this would query the NVD API.
        For the hackathon demo, we use a small lookup table.

        Args:
            cve_id: CVE identifier (e.g., 'CVE-2020-8203').

        Returns:
            CWE identifier string, or None if not found.
        """
        # Demo lookup table
        cve_to_cwe = {
            "CVE-2020-8203": "CWE-1321",   # lodash prototype pollution
            "CVE-2021-23337": "CWE-77",     # lodash command injection
            "CVE-2021-44906": "CWE-1321",   # minimist prototype pollution
            "CVE-2022-0235": "CWE-601",     # node-fetch redirect
        }
        return cve_to_cwe.get(cve_id)

    def map_vulnerable_dependency(self, cve_id: str) -> ComplianceResult:
        """Map a CVE found in a third-party package to the compliance frameworks.

        For an outdated package, the control that applies is about using
        components with known vulnerabilities (CWE-1035), whatever the flaw
        inside the package is.

        Args:
            cve_id: CVE identifier (e.g., 'CVE-2020-8203').

        Returns:
            ComplianceResult for CWE-1035, with a summary that names the CVE.
        """
        result = self.map_cwe("CWE-1035")
        result.summary = self._build_summary(result, fixed=cve_id)
        return result

    @staticmethod
    def _parse_cwe_number(cwe_id: str) -> Optional[int]:
        """Parse a CWE number from various formats.

        Supports: 'CWE-89', 'cwe-89', '89', 89
        """
        if isinstance(cwe_id, int):
            return cwe_id

        cwe_str = str(cwe_id).strip().upper()
        if cwe_str.startswith("CWE-"):
            cwe_str = cwe_str[4:]

        try:
            return int(cwe_str)
        except ValueError:
            return None

    @staticmethod
    def _build_summary(result: ComplianceResult, fixed: Optional[str] = None) -> str:
        """Build a human-readable compliance summary."""
        fixed = fixed or result.cwe_id
        controls = []

        if result.owasp:
            controls.append(f"OWASP {result.owasp.category_name}")
        if result.nist:
            controls.append(f"NIST {result.nist.control_id} ({result.nist.control_name})")
        if result.cis_control_id:
            controls.append(
                f"CIS Control {result.cis_control_id} ({result.cis_control_name})"
            )

        if not controls:
            return f"No compliance framework mapping found for {fixed}"

        return f"Fixing {fixed} relates to " + ", ".join(controls) + "."

    @staticmethod
    def _load_json(path: str) -> Optional[dict]:
        """Load a JSON file safely."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            logger.warning("Framework file not found: %s", path)
            return None
        except json.JSONDecodeError as e:
            logger.error("Invalid JSON in %s: %s", path, e)
            return None
