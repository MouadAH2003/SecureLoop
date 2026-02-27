# Context Collector Agent

## Purpose

The **Context Collector** is the first agent in the SecureLoop pipeline. It fires when GitLab detects a new security vulnerability and gathers all the context downstream agents need to analyze and fix the issue.

## Trigger

- **Event:** `security_finding_created`
- **Filters:** Critical, High, and Medium severity findings

## What It Collects

| Data | Source | Purpose |
|------|--------|---------|
| Vulnerable file content | Repository | Gives Analyzer full code context |
| Related test files | `tests/`, `__tests__/`, etc. | Fixer needs these to update/add tests |
| Code style config | `.eslintrc`, `.prettierrc`, etc. | Fixer matches repo style |
| Dependency manifest | `package.json`, `requirements.txt` | Analyzer flags bloated deps |
| CODEOWNERS | `CODEOWNERS` file | MR Creator assigns reviewers |

## Output

A structured JSON **context bundle** passed to Agent 2 (Analyzer) containing all collected data.

## Configuration

Set the following in your GitLab project:

1. Enable SAST/DAST scanners in `.gitlab-ci.yml`
2. Ensure the Duo Agent Platform is enabled for the project
3. Configure security scan policies to generate findings
