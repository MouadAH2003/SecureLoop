# SecureLoop — Architecture

## Overview

SecureLoop is a **multi-agent orchestration flow** built on the GitLab Duo Agent Platform. It is designed to chain 5 stateless agents that fix security vulnerabilities detected by GitLab scanners.

This page describes the design. It has not run end to end on a live GitLab project; see the limitations in the [README](../README.md#current-limitations).

## System Flow

```mermaid
graph TD
    T["🛡️ GitLab Security Scan<br/>security_finding_created"] -->|triggers| A1
    
    A1["📦 Context Collector<br/>Gathers files, tests, style, deps"] -->|context_bundle| A2
    
    A2["🧠 Analyzer (Claude)<br/>Exploitability, fix class, risk"] -->|analysis JSON| D{Exploitable?}
    
    D -->|No| DISMISS["✅ Dismiss Finding<br/>Post reason to issue"]
    D -->|Yes| A3
    
    A3["🔧 Fixer<br/>Generates patch + tests"] -->|fix output| A4
    
    A4["📋 Compliance Mapper<br/>OWASP, NIST, CIS mapping"] -->|compliance data| A5
    
    A5["📝 MR Creator<br/>Opens documented MR"] -->|merge_request| DONE["🎉 MR Ready for Review"]

    style T fill:#ff6b6b,stroke:#333,color:#fff
    style A2 fill:#7c5cbf,stroke:#333,color:#fff
    style DISMISS fill:#2ecc71,stroke:#333,color:#fff
    style DONE fill:#2ecc71,stroke:#333,color:#fff
```

## Agent Details

### Agent 1: Context Collector
| Property | Value |
|----------|-------|
| **Trigger** | `security_finding_created` (GitLab event) |
| **Model** | `claude-sonnet-4-6` |
| **Input** | Vulnerability finding metadata |
| **Output** | Context bundle (affected file, tests, style config, deps, codeowners) |

### Agent 2: Analyzer (Claude-Powered)
| Property | Value |
|----------|-------|
| **Trigger** | Flow input from Context Collector |
| **Model** | `claude-opus-4-6` (Anthropic) — qualifies for Anthropic prize |
| **Input** | Full context bundle |
| **Output** | Structured JSON: exploitability, fix class, risk, dependency bloat flags |

This is the **most compute-intensive** and **most critical** agent. It uses Claude's chain-of-thought reasoning to determine if a vulnerability is actually exploitable and what fix is appropriate.

### Agent 3: Fixer
| Property | Value |
|----------|-------|
| **Trigger** | Flow input from Analyzer |
| **Model** | `claude-sonnet-4-6` |
| **Input** | Analysis + context bundle |
| **Output** | Branch, unified diff, test diff, commit message |

### Agent 4: Compliance Mapper
| Property | Value |
|----------|-------|
| **Trigger** | Flow input from Fixer |
| **Model** | `claude-sonnet-4-6` |
| **Input** | Analysis + fix output |
| **Output** | OWASP/NIST/CIS mapping + compliance summary |

### Agent 5: MR Creator
| Property | Value |
|----------|-------|
| **Trigger** | Flow input from Compliance Mapper |
| **Model** | `claude-sonnet-4-6` |
| **Input** | All upstream data (analysis, fix, compliance, context) |
| **Output** | Fully documented merge request |

## Data Flow

```mermaid
sequenceDiagram
    participant GL as GitLab Scanner
    participant CC as Context Collector
    participant AN as Analyzer (Claude)
    participant FX as Fixer
    participant CM as Compliance Mapper
    participant MR as MR Creator

    GL->>CC: security_finding_created
    CC->>CC: Read affected file
    CC->>CC: Find related tests
    CC->>CC: Read style config
    CC->>AN: context_bundle
    AN->>AN: Trace data flow
    AN->>AN: Assess exploitability
    AN->>AN: Classify fix
    AN->>FX: analysis JSON
    FX->>FX: Match code style
    FX->>FX: Generate patch
    FX->>FX: Generate tests
    FX->>CM: fix output
    CM->>CM: Map CWE → OWASP
    CM->>CM: Map CWE → NIST
    CM->>MR: compliance data
    MR->>GL: Create MR with full description
```

## Sustainability Design (Green Agent Prize)

SecureLoop is designed for compute efficiency:

1. **Stateless agents** — no persistent state between runs, minimal memory footprint
2. **Result caching** — intermediate results cached for 24h to avoid re-computation
3. **Right-sized models** — Claude Opus 4.6 (the most powerful model) is used only for the Analyzer step; all other agents run on the lighter Claude Sonnet 4.6, minimizing compute cost
4. **Dependency health scoring** — the Analyzer flags bloated/unused dependencies, and the MR includes a Dependency Health Score with specific removal recommendations
5. **Early termination** — if the vulnerability is not exploitable, the flow stops after Agent 2 (no unnecessary patch generation). This is in `flows/secureloop_flow.yaml`, not yet in `flows/secureloop.yml`

## Backend Tools

| Tool | Purpose |
|------|---------|
| `tools/gitlab_api.py` | GitLab API wrapper (MRs, issues, files, branches) |
| `tools/dependency_scorer.py` | Dependency health analysis and energy scoring |
| `tools/compliance_engine.py` | CWE → OWASP/NIST/CIS mapping engine |
| `tools/agent_outputs.py` | Checks for the agents' JSON answers, and the deployment risk score |
| `tools/context.py` | Related test lookup and CODEOWNERS parsing |
