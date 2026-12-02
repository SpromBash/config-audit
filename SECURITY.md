# Security Policy

## Authorised use only

config-audit is a security tool. Use it **only** against systems you own or for which
you hold **explicit written permission** (your own lab, Hack The Box machines over
the HTB VPN, a signed engagement or a bug bounty program's published scope).
Testing systems without authorisation is illegal in most jurisdictions and is
never a supported use.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem in config-audit itself.
Report it privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/SPROMbash/config-audit/security/advisories/new>).

Include the version, the steps to reproduce and the impact. You will get an
answer within 7 days. Supported version: the latest commit on `main`.

## Secrets

This repository must never contain secrets. A gitleaks hook (`.pre-commit-config.yaml`)
and a CI job (`.github/workflows/gitleaks.yml`) block them. API keys are read from
environment variables; see `.env.example` when the tool needs any.
