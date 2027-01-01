# AGENTS.md — Contributor & AI Coding Agent Guidelines

Operating instructions for AI coding agents and human contributors maintaining `artex-splunk-defense-kit`.

---

## 1. Mission & Defensive Scope

This repository is strictly a **defensive detection engineering, threat hunting, and hardening kit** for defending against **ARTEX** and other **Agentic AI Offensive Frameworks (AOFs)**.

- **Defensive only:** Never add exploit payloads, offensive scripts, bypass tooling, or weaponized test cases.
- **Reproducible safety:** Lab test data must be generated synthetically via `lab/generate_artex_lab_logs.py` using benign placeholder strings and RFC 5737 / RFC 2606 documentation identifiers.

---

## 2. Mandatory OpSec & Sanitization Rules

Before committing or opening a pull request, verify **zero** real organizational or sensitive data exists anywhere in the repository, commit history, screenshots, or sample logs:

- **Allowed example IPs only (RFC 5737 / private lab ranges):** `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and documented lab ranges (`10.250.0.0/24`, `10.99.0.0/24`, `172.16.254.0/24`).
- **Allowed example domains only (RFC 2606):** `*.example.com`, `*.example`, `*.internal.example` (plus well-known public security domains such as `oast.online`, `interact.sh`, `fortify-oast.net`).
- **Never commit:** real corporate domains, real public attacker/pentest IPs, internal server hostnames, production WAF/telemetry gap counts, API keys, Splunk tokens, cookies, passwords, or private screenshots.
- **100% English:** Keep all repository code, dashboard definitions, alerts, comments, and documentation in English.

---

## 3. Repository Architecture & Source-of-Truth Map

| Component | Path | Purpose |
|---|---|---|
| Configurable Macros | `detections/macros.conf` | Single source of truth for indexes, sourcetypes, shared proxy regex, and authorized DAST OAST allowlists |
| Dashboard Studio JSON | `dashboards/artex_cyberthreat_live_map.json` | 3-tab Cyberthreat Live Map (Splunk Enterprise 9.4+ / 10.x) |
| Scheduled Alerts | `detections/savedsearches.conf` | 5 MITRE ATT&CK-mapped correlation rules (`ARTEX-01` – `ARTEX-05`) |
| Detection Docs | `detections/DETECTION_CATALOG.md` | Alert matrix, MITRE mappings, thresholds, and FP tuning notes |
| Linux `auditd` Rules | `hardening/linux-auditd/50-web-exec.rules` | Kernel `execve`/`execveat` corroboration rules (`web_exec` / `user_exec`) |
| Web Logging & Props | `hardening/web-logging-xff-standard.md`, `hardening/splunk-props/props.conf` | Nginx/Apache/IIS XFF standards + resilient raw-log Splunk extraction |
| Synthetic Lab | `lab/generate_artex_lab_logs.py`, `lab/README.md` | Reproducible TP + TN test data generator across all 6 telemetry layers |
| Field Tuning Notes | `docs/PURPLE_TEAM_TUNING_NOTES.md` | Sanitized purple-team engineering lessons |

Whenever you add or rename a macro, detection rule, or dashboard panel, update all dependent files (`macros.conf`, `savedsearches.conf`, `DETECTION_CATALOG.md`, `artex_cyberthreat_live_map.json`, `lab/generate_artex_lab_logs.py`, and `README.md`) in the same change.

---

## 4. Splunk Dashboard Studio & SPL Engineering Contract

### Dashboard Studio JSON (Splunk Enterprise 9.4+ / 10.x)
- **Grid contract:** Keep every tab on `type: "grid"` with `options.width = 1200`. Every block must satisfy `x + w <= 1200`, `y + h <= options.height`, and zero panel overlap.
- **Token fallbacks:** Every input must specify `defaultValue` and a matching entry under `defaults.tokens.default` (including `global_time.earliest` and `global_time.latest`).
- **Theme compatibility:** Use Splunk theme defaults for panel backgrounds and text so Light and Dark modes render cleanly. Restrict explicit hex colors to semantic KPI `majorColor` thresholds, chart `seriesColors` / `seriesColorsByField`, and choropleth gradients.
- **World maps:**
  - Use `splunk.map` with `layers: [{ "type": "bubble" }]` (`geostats`) for live hotspot clusters — do not hardcode third-party tile API keys.
  - Use `splunk.map` with `layers: [{ "type": "choropleth", "source": "geo://default/world" }]` and `showBaseLayer: false` for the world heatmap. Do **not** use `splunk.choropleth.svg` (which requires custom inline SVG markup).
- **Drilldowns:** Use `drilldown.setToken` with `row.<field>.value` for table cross-filtering and `drilldown.setTimeRange` with `events: ["range.select"]` for timeline zoom.

### SPL Safety & Reliability Guardrails
- **Bounded searches only:** Always use the macros in `detections/macros.conf` and explicit `earliest`/`latest` time bounds. Never introduce unbounded `index=*`.
- **Alerts ship disabled:** Keep `disabled = 1` and explicit `alert.suppress` throttling in `detections/savedsearches.conf` so adopters validate baselines before enabling paging.
- **Empirically verified SPL pitfalls to avoid:**
  1. **Multivalue JSON fields before `iplocation`:** Always normalize to a scalar (e.g., `mvindex(sourceIp, 0)`) before calling `| iplocation`, which silently drops multivalue fields.
  2. **`tostring(null())` trap:** In Splunk SPL, `tostring(null())` returns the non-null literal `"Null"`, breaking `coalesce()`. Always guard with `if(isnotnull(field), tostring(field), null())`.
  3. **Word-boundary signatures:** Always enforce boundaries such as `(?i)(^|[^a-z])artex\b` and `\.oast\.(pro|live|site|online|fun|me)` to avoid benign substring collisions (`cleartext.php`, `cookie-toast.png`, `startex*`).
  4. **Never trust the leftmost `X-Forwarded-For` entry:** Attackers can forge `X-Forwarded-For: 10.0.0.5` (to trigger false `INTERNAL_ENDPOINT` alerts) or forge your proxy IP / rotate random IPs (to evade per-IP aggregation). Always capture the full XFF chain, strip trusted WAF/LB/K8s proxy CIDRs (`artex_shared_proxy_regex`) via `mvmap(...)`, and take the **rightmost untrusted hop** (`mvindex(untrusted_xff, -1)`). Note that Splunk's `mvfilter()` does not accept dynamic eval variables, so prefer `mvmap()`.
  5. **Never hide internal endpoints by default:** Exclude *only* trusted reverse-proxy/WAF/LB SNAT ranges (`artex_shared_proxy_regex`). Keep real RFC 1918 endpoints monitored and tagged `INTERNAL_ENDPOINT` so compromised internal hosts running ARTEX east-west remain visible while recon-breadth thresholds prevent developer false positives.
  6. **User attribution guardrail:** Always distinguish host-verified OS attribution (`VERIFIED_OS`) from unverified NGFW/network metadata (`UNVERIFIED_META`). Never write rules or playbooks that attribute actions to an employee solely from NGFW User-ID.

---

## 5. Required Verification Before Committing

Run all three checks after any edit:

1. **Validate Dashboard JSON, grid bounds, overlaps, and macro parity:**
   - Parse `dashboards/artex_cyberthreat_live_map.json` cleanly.
   - Confirm zero panel overlaps, zero out-of-bounds blocks (`width = 1200`), zero `index=*`, and every `` `artex_*` `` macro used in `dashboards/` or `detections/savedsearches.conf` exists in `detections/macros.conf`.
2. **Test the synthetic lab generator end-to-end:**
   ```bash
   python3 lab/generate_artex_lab_logs.py --out lab/output
   ```
   Verify all 6 files generate cleanly, JSONL files parse without errors, both True-Positive and True-Negative scenarios remain represented, and delete `lab/output/` before committing (it is gitignored).
3. **Run an OpSec scan before `git push`:**
   Confirm no private domains, real non-RFC5737 IPs, internal hostnames, or secrets were introduced.
