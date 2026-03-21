<p align="center">
  <h1 align="center">🔒 SecureLoop</h1>
  <p align="center"><strong>From vulnerability detection to merge-ready fix — fully autonomous.</strong></p>
  <p align="center">
    <a href="#architecture">Architecture</a> •
    <a href="#quick-start">Quick Start</a> •
    <a href="#agents">Agents</a> •
    <a href="#demo">Demo</a> •
    <a href="#sustainability">Sustainability</a>
  </p>
</p>

---

## The Problem

AI is accelerating code shipping, but **security review is becoming the #1 bottleneck.** GitLab's built-in SAST/DAST/dependency scanners surface hundreds of vulnerabilities — but fixing them still requires a developer to manually:

- Re-read affected code and understand the CVE
- Write a style-consistent fix
- Write or update tests
- Open a merge request with full documentation
- Map the fix to compliance frameworks

This takes **days per issue.** Teams accumulate hundreds of unresolved findings. SecureLoop eliminates this bottleneck entirely.

## The Solution

SecureLoop is a **multi-agent orchestration flow** on the [GitLab Duo Agent Platform](https://docs.gitlab.com/ee/user/duo_agent/) that takes a vulnerability from **detection → analysis → fix → tested MR** — completely autonomously. Zero human intervention until review.

---

## Architecture

```mermaid
graph TD
    T["🛡️ GitLab Security Scan Trigger"] --> A1
    A1["📦 Agent 1: Context Collector"] --> A2
    A2["🧠 Agent 2: Analyzer (Claude)"] --> A3
    A3["🔧 Agent 3: Fixer"] --> A4
    A4["📋 Agent 4: Compliance Mapper"] --> A5
    A5["📝 Agent 5: MR Creator"]

    style T fill:#ff6b6b,stroke:#333,color:#fff
    style A2 fill:#7c5cbf,stroke:#333,color:#fff
```

| Agent | Role | Model |
|-------|------|-------|
| **Context Collector** | Gathers affected files, related tests, code style conventions | — |
| **Analyzer** | Claude-powered reasoning about exploitability, fix class, risk | `claude-opus-4-6` (Anthropic) |
| **Fixer** | Generates unified diff patch + unit tests, style-matched | — |
| **Compliance Mapper** | Maps fix to OWASP Top 10, NIST 800-53, CIS Controls | — |
| **MR Creator** | Opens fully documented merge request with compliance table | — |

> See [docs/architecture.md](docs/architecture.md) for the full technical deep-dive.

---

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+ (for the demo app)
- GitLab account with Duo Agent Platform access
- GitLab personal access token with `api` scope

### Setup

```bash
# Clone the repository
git clone https://gitlab.com/gitlab-ai-hackathon/participants/15196806.git
cd 15196806

# Install Python dependencies
pip install -r requirements.txt

# Set up environment variables
export GITLAB_TOKEN="your-personal-access-token"
export GITLAB_URL="https://gitlab.com"
export GITLAB_PROJECT_ID="your-project-id"

# Run the demo vulnerable app
cd demo/vulnerable_app
npm install
node app.js
```

> See [docs/setup.md](docs/setup.md) for the full step-by-step guide.

---

## Agents

### 1. Context Collector
Triggered by `security_finding_created` events. Pulls the affected source file, related test files, and project style conventions into a structured context bundle.

### 2. Analyzer (Claude-powered) 🧠
The heart of SecureLoop. Uses **Claude via Anthropic** (through GitLab's integration) to:
- Assess whether the vulnerability is actually exploitable in this codebase
- Classify the fix type (parameterized query, input validation, dependency upgrade, etc.)
- Flag dependency bloat for sustainability scoring
- Output structured JSON for downstream agents

### 3. Fixer
Reads the codebase's existing style (indentation, naming, test patterns) and generates:
- A **unified diff** patch that can be applied via `git apply`
- Updated or new unit tests covering the fix

### 4. Compliance Mapper
Maps the fix to industry compliance frameworks:
- **OWASP Top 10** (2021)
- **NIST 800-53**
- **CIS Controls**

### 5. MR Creator
Opens a fully documented merge request including:
- Vulnerability description & CVE reference
- Fix rationale & code diff
- Test coverage evidence
- Compliance framework mapping table
- Deployment risk score (1–10)
- Reviewer assignment via CODEOWNERS

---

## Demo

The `demo/vulnerable_app/` directory contains an Express.js application with **intentional security vulnerabilities**:

| Vulnerability | Type | CVE |
|--------------|------|-----|
| SQL Injection | CWE-89 | — |
| Cross-Site Scripting (XSS) | CWE-79 | — |
| Vulnerable dependency | `lodash@4.17.11` | CVE-2020-8203 |

Run a GitLab SAST scan on this app to trigger SecureLoop's full agent pipeline.

---

## Sustainability 🌱

SecureLoop targets the **Green Agent Prize** through built-in sustainability features:

- **Dependency Health Score** — Agent 2 flags over-provisioned / bloated dependencies that add attack surface AND energy overhead
- **Energy-efficient design** — Agents are stateless, results are cached, Claude is only invoked for the highest-reasoning step
- **Bundle size tracking** — Final MR includes estimated savings from removing unused packages

---

## Testing

```bash
pytest tests/ -v
```

---

## Prize Categories Targeted

| Prize | Amount | Qualification |
|-------|--------|---------------|
| 🏆 Grand Prize | $15,000 | Most impactful overall agent |
| 🤖 Anthropic Category | $10,000–$13,500 | Claude/Anthropic via GitLab |
| 🌱 Green Agent | $3,000 | Sustainability angle |

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Agent Platform | GitLab Duo Agent Platform |
| AI Reasoning | Claude (Anthropic) via GitLab |
| Backend | Python 3.11+ |
| GitLab API | `python-gitlab` |
| Dependency Analysis | `pip-audit`, `safety`, `semgrep` |
| Compliance Mapping | Custom JSON + CVE NVD API |
| Demo App | Node.js / Express |
| Testing | `pytest` |
| License | MIT |

---

## Project Structure

```
secureloop/
├── agents/                  # GitLab Duo Agent definitions
│   ├── context_collector/
│   ├── analyzer/            # Claude-powered reasoning
│   ├── fixer/
│   ├── compliance_mapper/
│   └── mr_creator/
├── flows/                   # Agent orchestration flows
├── tools/                   # Python backend tools
├── demo/                    # Vulnerable demo app
├── tests/                   # pytest test suite
└── docs/                    # Architecture, setup, demo script
```

---

## License

This project is licensed under the [MIT License](LICENSE).

---

<p align="center"><em>Built for the <a href="https://devpost.com/software/secureloop">GitLab AI Hackathon</a> — SecureLoop: zero developer time from vulnerability to fix.</em></p>
