# Changelog

All notable changes to SecureLoop are documented here.

## [Unreleased]

### Changed
- The demos say that they are simulated. Both use the same sample answers (`demo/scenarios.py`), and take the diffs, compliance mapping, risk score and dependency score from the real code.
- The tests now check the code in `tools/`, the demo and the examples in the agents' prompts. Before, most of them only checked sample data inside the test files.
- The README says what has and hasn't been run on a live GitLab project.

### Fixed
- `GitLabClient.get_vulnerability` and `dismiss_vulnerability` always failed, because python-gitlab has no such object. They now call the REST endpoints.
- `GitLabClient.read_file` reported any error, such as no permission, as a missing file.
- `DependencyScorer.analyze_requirements_txt` never flagged anything, and an unreadable `package.json` got a perfect score.
- Looking up the tests of `user.js` also returned the tests of `users.js`.
- Owners in GitLab CODEOWNERS sections and inline comments were read wrongly.
- CIS Controls 16.2 and 13.4 had the wrong names, and CVE-2020-8203 had no compliance mapping.
- The demo app's `/config` route used a lodash function that CVE-2020-8203 doesn't affect, and the sample SQL injection payload didn't work.
- The web demo ran all five agents on the false positive instead of stopping after the Analyzer.

## [1.1.0] — 2026-08-29

### Added
- **Web demo** (`dashboard.py`) — a local page that steps through sample findings: before/after code, compliance mapping and merge request text.
- **Terminal CLI Demo Runner** (`demo_runner.py`) — CLI simulator with 4 sample scenarios (SQL Injection, XSS, Lodash CVE-2020-8203, False Positive auto-dismissal).
- **GitHub Actions CI Workflow** (`.github/workflows/ci.yml`) — 4-job pipeline: pytest (Python 3.11 + 3.12 matrix), code quality (pyflakes), dependency CVE audit (pip-audit), YAML config validation.
- **Technical Blog Post** (`docs/blog_post.md`) — how the pipeline is designed and why.
- `CONTRIBUTING.md` — developer setup guide, PR workflow, and contribution areas.
- `SECURITY.md` — responsible disclosure policy.

### Improved
- Updated `README.md` with GitHub badges and a web demo quick-start.
- Added Flask dependency to support the web dashboard.

## [1.0.0] — 2026-08-22 (GitLab AI Hackathon Submission)

### Initial Release
- 5-agent flow design: Context Collector → Analyzer → Fixer → Compliance Mapper → MR Creator.
- Claude Opus / Sonnet multi-model architecture with right-sized agent compute.
- OWASP Top 10 (2021), NIST 800-53 Rev 5, and CIS Controls v8 compliance engine.
- Dependency Health & Energy Scorer (Green Agent prize entry).
- Vulnerable Express.js demo application with SQL Injection (CWE-89), XSS (CWE-79), and Prototype Pollution (CVE-2020-8203).
- Python backend tools: `gitlab_api.py`, `compliance_engine.py`, `dependency_scorer.py`.
- pytest test suite.
- GitLab Duo Agent Platform flow YAML definitions.
