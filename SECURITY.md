# Security Policy & Responsible Defensive Use

## Defensive Purpose Only

This repository (`artex-splunk-defense-kit`) is published strictly for **defensive cybersecurity, detection engineering, blue-team readiness, and authorized purple-team validation**.

- No offensive payloads, exploit chains, or weaponized tooling are included.
- All IP addresses, hostnames, and sample telemetry in documentation and synthetic lab generators use RFC 5737 / RFC 2606 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `*.example.com`, `*.internal.example`).
- Never test detections or offensive frameworks against systems without explicit written authorization.

## Reporting Issues or Detection Bypasses

If you discover a detection evasion, false-positive edge case, or bug in any SPL query, dashboard definition, or `auditd` rule:

1. Open a GitHub Issue with sanitized sample log structures (never include production IP addresses, secrets, tokens, or private hostnames).
2. For sensitive evasion findings affecting live enterprise deployments, please open a private security advisory via GitHub's **Security → Advisories** tab instead of a public issue.
