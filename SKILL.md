---
name: claw-shield
description: Scans OpenClaw skills for malicious code before installation.
  Detects obfuscation, exfiltration, dangerous shell execution, and known attack
  patterns including ClawHavoc-style payloads. Returns a risk score and detailed
  safety report.
metadata: {"openclaw":{"emoji":"🛡️","requires":{"bins":["node"]}}}
---

# Claw Shield

Invoke this skill before installing any OpenClaw skill fetched from ClawHub or any untrusted source.
Point it at the skill directory and review the generated report before approving installation.

## Workflow

1. Run `npx claw-shield scan <path-to-skill>`.
2. Read the overall risk score, verdict, and category breakdown.
3. Inspect each finding by file and line number before deciding whether to install.

## Output Meaning

- `SAFE` means no meaningful malicious indicators were found and the skill is suitable to install.
- `SUSPICIOUS` means the skill has behavior worth manual review, but the evidence is not severe enough to block automatically.
- `DANGEROUS` means the skill shows strong indicators of risky behavior and should not be installed without deep review.
- `CRITICAL` means the skill contains direct malicious or stealth-heavy patterns and should be rejected.

## Risk Score Interpretation

- `0-10`: clean or near-clean result, usually installable
- `11-49`: suspicious behavior, install only with explicit review
- `50-79`: dangerous behavior, do not install
- `80-100`: critical behavior, reject immediately

## What Gets Flagged

- Obfuscation such as dynamic `eval`, `new Function`, base64 payload staging, and escape-heavy strings
- External network calls, WebSockets, DNS lookups, and environment-variable exfiltration
- Dynamic shell execution, VM sandboxes, and runtime `require()` indirection
- File-system access outside `process.cwd()` or `~/.openclaw/`
- Prototype-pollution writes and SKILL.md permission mismatches

Prefer the report over assumptions. A low score is a signal to proceed, not proof of safety.
