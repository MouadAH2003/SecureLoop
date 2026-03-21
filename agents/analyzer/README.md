# Analyzer Agent (Claude-Powered)

## Purpose

The **Analyzer** is the heart of SecureLoop. It uses **Claude (Anthropic)** via GitLab's integration to perform deep reasoning about vulnerability exploitability, fix classification, and dependency health — qualifying for the **Anthropic Category Prize**.

## Trigger

- **Type:** `flow_input` (receives context bundle from Context Collector)

## What It Does

1. **Reads** the CVE description and affected code in full context
2. **Traces** the data flow to determine if the vulnerability is actually exploitable
3. **Classifies** the fix type (parameterized query, input validation, dependency upgrade, etc.)
4. **Assesses** whether a fix can be safely auto-applied
5. **Re-evaluates** severity based on actual codebase context
6. **Flags** dependency bloat for the Green Agent sustainability score

## Output

A structured JSON analysis object containing:
- Exploitability assessment with reasoning
- Fix classification and rationale
- Risk reassessment
- Dependency health flags
- Energy savings estimates

## Why Claude?

Claude Opus 4.6 (Anthropic's most powerful model) excels at:
- **Chain-of-thought reasoning** about code security
- **Nuanced judgment** about exploitability vs. false positives
- **Structured output** generation from complex analysis
- **Following detailed system prompts** faithfully

See [system_prompt.md](system_prompt.md) for the full Claude system prompt.
