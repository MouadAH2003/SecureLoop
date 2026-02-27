# SecureLoop — 3-Minute Demo Video Script

## Goal
Show SecureLoop's complete flow: vulnerability detection → Claude analysis → auto-fix → documented MR. Demonstrate the zero-developer-time promise.

---

## 0:00–0:30 — The Problem

**Show:** The demo vulnerable app code in VS Code / GitLab Web IDE.

**Narration:**
> "This Express.js app has a classic SQL injection on line 106 — user input directly interpolated into a query. It also has lodash@4.17.11, which has a known prototype pollution CVE."

**Action:** Push the code to GitLab. Show the SAST pipeline starting.

> "GitLab's scanners catch these immediately. But here's the problem — who's going to fix them? It takes a developer hours to understand the CVE, write a style-consistent patch, add tests, and open an MR. Multiply that by hundreds of findings, and you have a security bottleneck."

---

## 0:30–1:30 — SecureLoop in Action

**Show:** GitLab pipeline completes. Security findings appear.

**Narration:**
> "Watch what happens next. SecureLoop fires automatically."

**Show:** Agent activity log (flow execution view):
1. **Context Collector** gathers the affected file, tests, and code style
2. **Analyzer** (Claude) reasons step-by-step about the SQL injection
3. Live output showing Claude's analysis JSON — exploitability, fix class, risk assessment

> "The Analyzer — powered by Claude through GitLab's Anthropic integration — traces the data flow from user input to the SQL query. It confirms the vulnerability is exploitable, classifies it as needing a parameterized query fix, and flags lodash as a bloated dependency."

**Show:** Fixer agent generating the unified diff patch

> "Now the Fixer generates a surgical patch — just the SQL parameterization — and creates a matching test case. It follows the project's existing code style exactly."

---

## 1:30–2:30 — The Result

**Show:** The auto-generated Merge Request in GitLab.

> "Here's the merge request SecureLoop created — completely on its own."

**Walk through the MR description:**
- **What Was Found** section — CVE, CWE, severity
- **What Was Changed** — fix rationale with diff
- **Compliance Coverage** — OWASP A03 Injection, NIST SI-10, CIS 16.2
- **Test Coverage** — new test for SQL injection prevention
- **Risk Score** — 3/10, auto-fixable with high confidence
- **Sustainability Note** — lodash flagged, 1.2MB potential savings

> "Every section is populated automatically. A reviewer can approve this in minutes, not hours."

**Show:** Reviewers assigned from CODEOWNERS, labels applied.

---

## 2:30–3:00 — Impact

**Show:** Before/after — the security findings dashboard.

> "Zero developer time spent on this fix. The compliance tracking issue was updated automatically. And SecureLoop's sustainability analysis flagged two unnecessary dependencies that add over a megabyte of bloat."

> "SecureLoop turns GitLab security scanners from noise generators into an autonomous remediation pipeline. From vulnerability to merge-ready fix — fully autonomous."

**End card:** SecureLoop logo, GitLab AI Hackathon branding, team info.
