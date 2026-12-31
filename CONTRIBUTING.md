# Contributing to `artex-splunk-defense-kit`

Contributions from blue teams, SOC analysts, detection engineers, and purple-team researchers are welcome!

## High-Value Contributions
- **New WAF / Edge Adapters:** Field-mapping examples in `detections/macros.conf` for Cloudflare, AWS WAF, Akamai, F5 BIG-IP ASM/AWAF, Imperva, or Radware.
- **Additional EDR / Host Corroboration Rules:** Schema mappings for CrowdStrike Falcon, Microsoft Defender for Endpoint, SentinelOne, or Cortex XDR.
- **Evasion & False-Positive Case Studies:** Sanitized tuning notes demonstrating how agentic frameworks behave against real web stacks and how to separate them from legitimate developer/CI/CD automation.

## Contribution Checklist
1. **Sanitize everything:** Never include real organization names, production domains, non-RFC5737 public IPs, internal server names, API keys, or Splunk tokens.
2. **Validate JSON & SPL:** Ensure any dashboard JSON passes schema/bounds checks (1200px grid, zero panel overlap, Light/Dark theme defaults) and every SPL search uses explicit time bounds and avoids unbounded `index=*`.
3. **Include synthetic test coverage:** If adding a new detection rule, extend `lab/generate_artex_lab_logs.py` so contributors can verify both true positives and benign noise locally.
