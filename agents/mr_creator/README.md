# MR Creator Agent

## Purpose

The **MR Creator** is the final agent in the SecureLoop pipeline. It produces pollished, fully-documented merge requests that give reviewers everything they need to confidently approve the fix.

## Trigger

- **Type:** `flow_input` (receives data from all upstream agents)

## What It Creates

Each MR includes:

| Section | Content |
|---------|---------|
| **What Was Found** | CVE ID, CWE, severity, affected file and line |
| **What Was Changed** | Fix rationale, diff, files changed |
| **Compliance Coverage** | OWASP, NIST, CIS mapping table |
| **Test Coverage** | New/updated tests with diff |
| **Risk Score** | 1–10 deployment risk with breakdown |
| **Sustainability Note** | Dependency health flags, energy savings |

## MR Template

The template at `templates/mr_description.md` uses Handlebars-style variables (`{{variable}}`) that are populated from upstream agent outputs.

## Reviewer Assignment

Reviewers are automatically assigned based on the `CODEOWNERS` file for the affected files.
