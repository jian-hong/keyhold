# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Use [GitHub private vulnerability reporting](https://github.com/jian-hong/keyhold/security/advisories/new) if enabled, or contact the maintainer through GitHub with minimal reproduction details.

Include:

- Affected version and component (CLI, vault format, policy YAML parser, audit log)
- Steps to reproduce
- Impact assessment (confidentiality / integrity / availability)

We aim to acknowledge reports within 7 days.

## Scope Notes (v0.1)

`keyhold` protects against casual secret leakage and unapproved destination release on a single-user workstation. It does **not** protect against a malicious process running as the same OS user with memory access, kernel-level attackers, or physical disk theft without a strong vault passphrase.