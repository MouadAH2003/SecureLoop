"""
SecureLoop — Demo Scenarios

The four findings that dashboard.py and demo_runner.py step through.

No model and no GitLab server is called. The Analyzer's and Fixer's answers are
sample data written by hand in SCENARIOS. Everything that SecureLoop does in
plain Python is run for real by load_scenarios(): the patch is a diff against
the files in demo/vulnerable_app, and the output checks, compliance mapping,
risk score and dependency score come from the modules in tools/.
"""

import difflib
from pathlib import Path

from tools.agent_outputs import calculate_risk_score, validate_analysis, validate_fix
from tools.compliance_engine import ComplianceEngine
from tools.dependency_scorer import DependencyScorer

ROOT = Path(__file__).resolve().parent.parent
APP = "demo/vulnerable_app/app.js"
PACKAGE = "demo/vulnerable_app/package.json"

DISCLAIMER = (
    "Simulated run: the AI answers are sample data. "
    "No model or GitLab server is called."
)

# "edits" are the Fixer's sample answer: (old text, new text) in "file".
# "block" is where the code shown on screen starts and ends.
SCENARIOS = [
    {
        "id": "SEC-2026-0891",
        "title": "SQL Injection (CWE-89) in Express.js Route",
        "type": "SQL Injection",
        "severity": "CRITICAL",
        "file": APP,
        "snippet": """const query = "SELECT * FROM users WHERE id = '" + userId + "'";""",
        "block": ("app.get('/users'", "\n});"),
        "analysis": {
            "cve_id": "CWE-89",
            "cwe_id": "CWE-89",
            "vulnerability_type": "SQL Injection",
            "exploitable_in_context": True,
            "exploitability_reasoning": (
                "req.query.id goes straight into the SQL string, with no "
                "validation or placeholder in between. An id such as "
                "' OR '1'='1 changes the query."
            ),
            "risk_reassessment": "critical",
            "fix_class": "parameterized_query",
            "auto_fixable": True,
            "fix_rationale": "Pass the id as a query parameter instead of building the SQL text.",
            "confidence": 0.95,
        },
        "edits": [
            (
                "// ⚠️ VULNERABLE: Direct string interpolation in SQL query",
                "// Parameterized query: the id is never read as SQL",
            ),
            (
                """const query = "SELECT * FROM users WHERE id = '" + userId + "'";""",
                'const query = "SELECT * FROM users WHERE id = ?";',
            ),
            ("db.get(query, (err, row) => {", "db.get(query, [userId], (err, row) => {"),
        ],
        "commit_message": "fix(security): parameterize the user lookup query (CWE-89)",
        "generated_test": """describe('GET /users', () => {
    it('treats an injection payload as a plain id', async () => {
        const payload = "' OR '1'='1";
        const res = await request(app).get(`/users?id=${encodeURIComponent(payload)}`);
        expect(res.status).toBe(404); // the vulnerable version answers 200 with a user
    });
});""",
    },
    {
        "id": "SEC-2026-0079",
        "title": "Cross-Site Scripting (CWE-79) in Search Endpoint",
        "type": "Cross-Site Scripting",
        "severity": "HIGH",
        "file": APP,
        "snippet": "<p>You searched for: ${searchQuery}</p>",
        "block": ("app.get('/search'", "\n});"),
        "analysis": {
            "cve_id": "CWE-79",
            "cwe_id": "CWE-79",
            "vulnerability_type": "Cross-Site Scripting",
            "exploitable_in_context": True,
            "exploitability_reasoning": (
                "req.query.q is written into the HTML response without escaping, "
                "so a <script> tag in the search text runs in the visitor's browser."
            ),
            "risk_reassessment": "high",
            "fix_class": "output_encoding",
            "auto_fixable": True,
            "fix_rationale": "Escape HTML characters before the search text goes into the page.",
            "confidence": 0.93,
        },
        "edits": [
            (
                "    const searchQuery = req.query.q || '';\n",
                "    const escapeHtml = (text) => String(text).replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`);\n"
                "    const searchQuery = escapeHtml(req.query.q || '');\n",
            ),
            (
                "// ⚠️ VULNERABLE: User input rendered directly in HTML without escaping",
                "// searchQuery is escaped above, so the browser shows it as text",
            ),
        ],
        "commit_message": "fix(security): escape the search text in the results page (CWE-79)",
        "generated_test": """describe('GET /search', () => {
    it('shows a script tag as text', async () => {
        const payload = '<script>alert(1)</script>';
        const res = await request(app).get(`/search?q=${encodeURIComponent(payload)}`);
        expect(res.text).not.toContain(payload);
        expect(res.text).toContain('&#60;script&#62;');
    });
});""",
    },
    {
        "id": "SEC-2026-8203",
        "title": "Vulnerable Dependency: lodash 4.17.11 (CVE-2020-8203)",
        "type": "Vulnerable Dependency",
        "severity": "HIGH",
        "file": PACKAGE,
        "snippet": '"lodash": "4.17.11"',
        "block": ('    "dependencies"', "\n    }"),
        "analysis": {
            "cve_id": "CVE-2020-8203",
            "cwe_id": "CWE-1321",
            "vulnerability_type": "Prototype Pollution",
            "exploitable_in_context": True,
            "exploitability_reasoning": (
                "POST /config passes keys from the request body to "
                "_.zipObjectDeep, one of the functions this CVE affects. A key "
                "such as __proto__.polluted changes every object in the app."
            ),
            "risk_reassessment": "high",
            "fix_class": "dependency_upgrade",
            "auto_fixable": True,
            "fix_rationale": "Upgrade lodash to 4.17.21, which ignores __proto__ in key paths.",
            "confidence": 0.9,
        },
        "edits": [('"lodash": "4.17.11"', '"lodash": "4.17.21"')],
        "commit_message": "fix(security): upgrade lodash to 4.17.21 (CVE-2020-8203)",
        "generated_test": """describe('POST /config', () => {
    it('does not change Object.prototype', async () => {
        await request(app).post('/config').send({ '__proto__.polluted': true });
        expect({}.polluted).toBeUndefined();
    });
});""",
    },
    {
        "id": "SEC-2026-9912",
        "title": "False Positive: Mock Token in a Test File (CWE-798)",
        "type": "Hardcoded Secret",
        "severity": "MEDIUM",
        "file": "tests/test_mock_keys.js",
        "snippet": 'const MOCK_TOKEN = "TEST_SAMPLE_BEARER_991823719";',
        # This file is made up for the scenario; it is not in the repository.
        "source": """// tests/test_mock_keys.js
const MOCK_TOKEN = "TEST_SAMPLE_BEARER_991823719";
test('auth header parser', () => {
    expect(parseBearer(MOCK_TOKEN)).toBe('VALID_TEST');
});""",
        "analysis": {
            "cve_id": "CWE-798",
            "cwe_id": "CWE-798",
            "vulnerability_type": "Hardcoded Secret",
            "exploitable_in_context": False,
            "exploitability_reasoning": (
                "The token is a made-up value in a unit test. It opens no real "
                "system and is not part of the deployed app."
            ),
            "risk_reassessment": "info",
            "fix_class": "other",
            "auto_fixable": False,
            "fix_rationale": "No fix needed.",
            "confidence": 0.97,
        },
    },
]


def load_scenarios() -> list[dict]:
    """Run the deterministic steps on the sample answers.

    Returns:
        The scenarios in display order, with every value the demos show.

    Raises:
        ValueError: If a sample answer doesn't match the agents' output format,
            or its edits don't fit the current files of the demo app.
    """
    engine = ComplianceEngine()
    return [_build(scenario, engine) for scenario in SCENARIOS]


def _build(scenario: dict, engine: ComplianceEngine) -> dict:
    analysis = scenario["analysis"]
    _require_valid(scenario["id"], validate_analysis(analysis))

    before = scenario.get("source") or _read(scenario["file"])
    if scenario["snippet"] not in before:
        raise ValueError(f"{scenario['id']}: snippet not found in {scenario['file']}")

    result = {
        "id": scenario["id"],
        "title": scenario["title"],
        "type": scenario["type"],
        "severity": scenario["severity"],
        "file": scenario["file"],
        "line": before[: before.index(scenario["snippet"])].count("\n") + 1,
        "snippet": scenario["snippet"],
        "analysis": analysis,
        "is_exploitable": analysis["exploitable_in_context"],
    }

    # The flow stops here for findings that are not exploitable.
    if not result["is_exploitable"]:
        return {**result, "before_code": before}

    after = before
    for old, new in scenario["edits"]:
        if after.count(old) != 1:
            raise ValueError(f"{scenario['id']}: edit must match once: {old!r}")
        after = after.replace(old, new)

    fix = {
        "branch_name": f"secureloop/fix-{analysis['cve_id']}",
        "fix_diff": _diff(scenario["file"], before, after),
        "files_changed": [scenario["file"]],
        "commit_message": scenario["commit_message"],
        "fix_summary": analysis["fix_rationale"],
    }
    _require_valid(scenario["id"], validate_fix(fix))

    if analysis["cve_id"].startswith("CVE-"):
        compliance = engine.map_vulnerable_dependency(analysis["cve_id"])
    else:
        compliance = engine.map_cwe(analysis["cwe_id"])

    result.update(
        before_code=_block(before, scenario["block"]),
        after_code=_block(after, scenario["block"]),
        generated_test=scenario["generated_test"],
        fix=fix,
        compliance=compliance.to_dict(),
        risk_score=calculate_risk_score(
            analysis["risk_reassessment"],
            analysis["confidence"],
            analysis["auto_fixable"],
            len(fix["files_changed"]),
        ),
        dependency_health=_dependency_health(scenario["file"], before, after),
    )
    result["mr_description"] = _mr_description(result)
    return result


def _require_valid(scenario_id: str, errors: list[str]) -> None:
    if errors:
        raise ValueError(f"{scenario_id}: {'; '.join(errors)}")


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def _block(text: str, markers: tuple[str, str]) -> str:
    start_marker, end_marker = markers
    start = text.index(start_marker)
    end = text.index(end_marker, start) + len(end_marker)
    return text[start:end]


def _diff(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
        )
    )


def _dependency_health(path: str, before: str, after: str) -> str:
    if path != PACKAGE:
        return "No dependency changes."
    scorer = DependencyScorer()
    old = scorer.analyze_package_json(before).health_score
    new = scorer.analyze_package_json(after).health_score
    return f"Dependency score: {old:.0f}/100 before, {new:.0f}/100 after."


def _mr_description(scenario: dict) -> str:
    analysis = scenario["analysis"]
    mappings = scenario["compliance"]["compliance_mappings"]
    return f"""## SecureLoop fix: {scenario['title']}

### What was found
- **Finding:** {analysis['vulnerability_type']} ({analysis['cve_id']}, {scenario['severity']})
- **Location:** `{scenario['file']}:{scenario['line']}`
- **Why it is exploitable:** {analysis['exploitability_reasoning']}

### What was changed
{analysis['fix_rationale']}

### Related controls
- **OWASP Top 10 (2021):** {mappings['owasp_top10']['category_name']}
- **NIST 800-53 Rev 5:** {mappings['nist_800_53']['control_id']} {mappings['nist_800_53']['control_name']}
- **CIS Controls v8:** {mappings['cis_controls']['control_id']} {mappings['cis_controls']['control_name']}

### Deployment risk
{scenario['risk_score']}/10

### Dependencies
{scenario['dependency_health']}
"""
