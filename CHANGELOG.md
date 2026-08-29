# Changelog

All notable changes to SecureLoop are documented here.

## [1.1.0] — 2026-08-29

### Added
- **Interactive Web Dashboard** (`dashboard.py`) — full-featured browser-based DevSecOps Operations Center with animated 5-agent pipeline visualizer, side-by-side diff inspector, compliance matrix viewer, and copy-ready merge request markdown.
- **Terminal CLI Demo Runner** (`demo_runner.py`) — Rich-powered interactive CLI simulator with 4 real-world scenarios (SQL Injection, XSS, Lodash CVE-2020-8203, False Positive auto-dismissal).
- **GitHub Actions CI Workflow** (`.github/workflows/ci.yml`) — 4-job pipeline: pytest (Python 3.11 + 3.12 matrix), code quality (pyflakes), dependency CVE audit (pip-audit), YAML config validation.
- **Career & Portfolio Showcase Toolkit** (`docs/career_toolkit.md`) — role-specific resume bullets, LinkedIn launch post, Twitter/X thread, and STAR interview pitch.
- **Technical Blog Post** (`docs/blog_post.md`) — publication-ready case study for Medium, Dev.to, and Substack.
- `CONTRIBUTING.md` — developer setup guide, PR workflow, and contribution areas.
- `SECURITY.md` — responsible disclosure policy.

### Improved
- Upgraded `README.md` with benchmark table (28s vs 4hr remediation), GitHub badges, and web dashboard quick-start.
- Added Flask dependency to support the web dashboard.

## [1.0.0] — 2026-08-22 (GitLab AI Hackathon Submission)

### Initial Release
- 5-agent autonomous orchestration flow: Context Collector → Analyzer → Fixer → Compliance Mapper → MR Creator.
- Claude Opus / Sonnet multi-model architecture with right-sized agent compute.
- OWASP Top 10 (2021), NIST 800-53 Rev 5, and CIS Controls v8 compliance engine.
- Dependency Health & Energy Scorer (Green Agent prize entry).
- Vulnerable Express.js demo application with SQL Injection (CWE-89), XSS (CWE-79), and Prototype Pollution (CVE-2020-8203).
- Python backend tools: `gitlab_api.py`, `compliance_engine.py`, `dependency_scorer.py`.
- Full pytest test suite — 54 tests covering all 5 agents.
- GitLab Duo Agent Platform flow YAML definitions.
