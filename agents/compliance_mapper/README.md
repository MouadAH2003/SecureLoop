# Compliance Mapper Agent

## Purpose

The **Compliance Mapper** maps each vulnerability fix to industry-standard compliance frameworks, making it easy for security teams to track remediation against organizational compliance requirements.

## Trigger

- **Type:** `flow_input` (receives analysis from Analyzer + fix from Fixer)

## Supported Frameworks

| Framework | Version | Mapping Source |
|-----------|---------|---------------|
| OWASP Top 10 | 2021 | `frameworks/owasp_top10.json` |
| NIST 800-53 | Rev. 5 | `frameworks/nist_800_53.json` |
| CIS Controls | v8 | Inline mapping via CWE |

## What It Does

1. Maps the vulnerability's CWE to OWASP Top 10 categories
2. Maps the CWE to NIST 800-53 control families
3. Identifies relevant CIS Controls
4. Generates a structured compliance table for the MR description
5. Updates the GitLab compliance tracking issue

## Output

Structured JSON with framework mappings and a human-readable compliance summary.
