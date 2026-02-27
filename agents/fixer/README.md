# Fixer Agent

## Purpose

The **Fixer** agent generates precise, minimal, style-consistent code patches and corresponding unit tests to remediate detected vulnerabilities.

## Trigger

- **Type:** `flow_input` (receives analysis from Analyzer + context from Context Collector)

## What It Does

1. Reads the Analyzer's fix classification and suggested approach
2. Analyzes the codebase's existing style conventions
3. Generates a **unified diff** patch that can be applied via `git apply`
4. Creates or updates **unit tests** covering the fix
5. Creates a new branch and commits the changes

## Key Principles

- **Surgical patches only** — no unrelated changes
- **Style-matched** — follows the project's indentation, naming, and test patterns
- **Zero new dependencies** — uses only what's in the project
- **Testable** — every fix comes with test coverage

## Output

Structured JSON containing:
- Branch name (e.g., `secureloop/fix-CVE-2024-XXXXX`)
- Fix diff and test diff in unified format
- Commit message following conventional commit format
- List of changed files
