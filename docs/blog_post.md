# Designing a 5-Agent Pipeline to Fix Security Vulnerabilities

*How I designed SecureLoop, a multi-agent flow that takes security scan findings, checks exploitability with Claude, and proposes patches with tests. It is a hackathon prototype: the agents have not run end to end on a live GitLab project yet.*

---

## The Problem with Security Scanners

If you work on a project with static analysis (SAST) enabled in CI, you already know the story: scanners are great at finding problems, but terrible at fixing them.

A scan runs on push, flags 40 warnings, and then... nothing happens. Fixing them requires someone to:
1. Figure out where the vulnerability is in the codebase and understand the CVE.
2. Check if it's actually exploitable or just scanner noise.
3. Write a fix that doesn't break surrounding code or style.
4. Write a unit test so it doesn't happen again.
5. Open a pull request and document which compliance control it maps to.

Because developers are busy shipping features, these findings sit in backlogs for months.

When the GitLab AI Hackathon came up, I wanted to design a pipeline for that entire loop — from vulnerability detection to a tested, documented merge request.

---

## Why a Single Prompt Doesn't Work

My first instinct (like most people) was: why not just take the vulnerability description, pass the file to an LLM, and say "fix this"?

In practice, that fails quickly for three reasons:

1. **Context Overload:** When you feed a whole file and a CVE description into one prompt, models tend to rewrite surrounding logic, change formatting, or make subtle behavioral changes that break existing tests.
2. **False Positive Noise:** Scanners flag things that aren't actually exploitable in runtime context (like a hardcoded mock token in a `/tests/` directory). A single prompt will happily write a fix for something that didn't need fixing.
3. **No Safety Verification:** You need deterministic steps — extracting repo conventions, generating regression tests, and mapping compliance frameworks — that shouldn't be left to generative guesswork.

The solution was to break the remediation into **5 discrete agents running in sequence**, each with a strict JSON input/output contract.

---

## Architecture: The 5-Agent Flow

```
GitLab SAST finding
       ↓
[1] Context Collector   — extracts affected file, related tests, code style, CODEOWNERS
       ↓
[2] Analyzer (Claude)   — traces data flow, checks exploitability, classifies fix type
       ↓                  if NOT exploitable → dismisses finding and stops here
[3] Fixer               — writes a surgical diff patch + new regression test
       ↓
[4] Compliance Mapper   — maps CWE to OWASP Top 10, NIST 800-53, CIS Controls
       ↓
[5] MR Creator          — generates documented Merge Request with risk score
```

---

### Step 1: Context Collector
Before calling an LLM, the Context Collector gathers:
- The affected source file and its line numbers
- Any existing test files for that component
- Repository style configs (`.eslintrc`, Prettier, or PEP 8 rules)
- CODEOWNERS data to know who should review the eventual MR

This creates a structured **Context Bundle** so downstream agents don't have to guess project conventions.

---

### Step 2: Analyzer & Early Termination
This is the core reasoning step. Using Claude, the Analyzer traces the data flow from the untrusted input source to the vulnerable sink.

It answers one critical question first: **Is this actually exploitable in this specific codebase?**

```json
{
  "cve_id": "CWE-89",
  "vulnerability_type": "SQL Injection",
  "exploitable_in_context": true,
  "exploitability_reasoning": "User input from req.query.id flows directly into raw SQLite query string via concatenation without parameterization.",
  "fix_class": "parameterized_query",
  "auto_fixable": true,
  "confidence": 0.98
}
```

If it's **not exploitable** (e.g. a mock token in a test fixture), the pipeline triggers **Early Termination**: it logs the reasoning, dismisses the finding in the dashboard, and stops. This prevents wasting LLM tokens and creating useless PR noise.

---

### Step 3: Fixer (Surgical Patches Only)
The Fixer produces two things:
1. **A unified diff**: Restricted to *only* the affected lines (e.g. swapping string interpolation for parameterized placeholders `?`).
2. **An automated regression test**: A unit test that specifically sends an exploit payload to ensure the fix works.

```diff
--- a/demo/vulnerable_app/app.js
+++ b/demo/vulnerable_app/app.js
@@ -114,3 +114,3 @@ app.get('/users', (req, res) => {
-    const query = "SELECT * FROM users WHERE id = '" + userId + "'";
-    db.get(query, (err, row) => {
+    const query = "SELECT * FROM users WHERE id = ?";
+    db.get(query, [userId], (err, row) => {
```

---

### Step 4: Compliance Mapping (Deterministic Lookups)
Security audits (SOC 2, ISO 27001, NIST) require mapping fixes to compliance controls. 

Rather than having an LLM generate these (which risks hallucinating control numbers), I built `compliance_engine.py`, which indexes JSON files of framework mappings at startup:
- **OWASP Top 10 (2021)**: Category `A03:2021 - Injection`
- **NIST 800-53 Rev 5**: Control `SI-10 (Information Input Validation)`
- **CIS Controls v8**: Control `16.2 (Establish and Maintain a Process to Accept and Address Software Vulnerabilities)`

Since it's a Python dictionary lookup, it's instant, free and gives the same answer every time.

---

### Step 5: MR Creator
The final agent packages everything into a standardized Merge Request description:
- Vulnerability metadata and CVE reference
- Patch rationale and code diff
- Test coverage proof
- Compliance matrix table
- Calculated risk score (1–10)
- Reviewer assignment from CODEOWNERS

---

## Testing & Local Demo

To show how the pipeline is meant to work without live GitLab credentials, I built two simulated demos. The AI answers in them are sample data; the diffs, compliance mapping and scores are computed by the real code:

1. **Web Dashboard (`dashboard.py`)**: A Flask-based UI where you can click through sample findings (SQLi, XSS, a vulnerable dependency, and a false positive) with before/after code.
2. **Terminal Runner (`demo_runner.py`)**: An interactive CLI using Python's `rich` library.

The pytest suite covers the compliance mapping, the GitLab client, the scoring, the checks on agent output and the demo.

```bash
# Run the test suite
python -m pytest tests/ -v

# Launch the local web dashboard
python dashboard.py
# Open http://127.0.0.1:5000
```

---

## What I Learned & What's Next

* **Deterministic beats generative for structured data:** A lookup table for compliance mapping can be tested. A model's answer to the same question has to be checked every time.
* **Early termination is essential:** Filtering out non-exploitable findings before generating code avoids wasted model calls and PR spam.
* **Next steps:** Running the flow on a live GitLab project and measuring the fixes, building a standalone CLI (`secureloop scan <file>`) that connects directly to Anthropic/OpenAI/Gemini APIs to scan arbitrary code files locally, and publishing a reusable GitHub Action.

The full source code is available on GitHub: **[github.com/MouadAH2003/SecureLoop](https://github.com/MouadAH2003/SecureLoop)**
