# Detection Catalog (`detections/savedsearches.conf`)

All five detections are parameterized via `detections/macros.conf`, bounded by explicit time windows, throttled by entity key, and validated against both real-world ARTEX purple-team telemetry and synthetic lab fixtures (`lab/generate_artex_lab_logs.py`).

## Summary Matrix

| Rule ID | Name | Schedule | Window | Severity | MITRE ATT&CK | Primary Data Sources |
|---|---|---|---|---|---|---|
| **ARTEX-01** | Agentic Behavioral Recon and WAF-Bypass Activity | `*/15 * * * *` | `-20m` | High (4) | `T1595.003`, `T1190`, `T1071.001` | Origin Web (`access_combined`, IIS), K8s Ingress |
| **ARTEX-02** | Multi-Vector Edge WAF Burst and Passive Policy Exposure | `*/15 * * * *` | `-20m` | High (4) | `T1190` | Edge / Cloud WAF JSON |
| **ARTEX-03** | Unexpected Outbound OAST and SSRF DNS Callback | `*/10 * * * *` | `-15m` | High (4) | `T1190`, `T1071.004` | Recursive / Authoritative DNS |
| **ARTEX-04** | Confirmed Web-to-Shell Execution Corroboration | `*/5 * * * *` | `-10m` | Critical (5) | `T1505.003`, `T1059` | Linux `auditd` (`SYSCALL`), EDR Agent |
| **ARTEX-05** | Explicit ARTEX NGFW Signature, SSRF Metadata, or Marker | `*/10 * * * *` | `-15m` | Critical (5) | `T1595`, `T1190`, `T1552.005` | NGFW/EDR Alerts, Origin Web, K8s Ingress |

---

## Tuning & False-Positive Engineering Notes

### 1. Why `ARTEX-01` Does NOT Exclude All RFC 1918 Private IPs
A common mistake in web detections is writing `WHERE NOT cidrmatch("10.0.0.0/8", src)` or dropping all RFC 1918 space. If an internal endpoint is compromised and an attacker deploys ARTEX internally, internal east-west traffic completely bypasses Cloud WAFs.

Instead, `ARTEX-01`:
- Excludes **only shared infrastructure proxies/SNATs** configured in `` `artex_shared_proxy_regex` `` (Load Balancers, K8s Ingress NAT nodes, `127.0.0.0/8`).
- Keeps every real internal client/VPN IP monitored and explicitly labels `Zone = INTERNAL_ENDPOINT` vs. `EXTERNAL`.
- Prevents single-app developer false positives (e.g., an engineer using browser + Python/Node AI CLI tools against an internal LLM gateway that returns intermittent HTTP `500`s) by requiring **recon breadth** (`UniqueURIs >= 25` or `HTTP 404 + 401/403 >= 30`), while still firing on **1 hit** for explicit offensive/retest UAs (`retest-verification`, `nuclei`, `sqlmap`, `ffuf`, `gobuster`, `feroxbuster`).

### 2. Right-to-Left Trusted-Hop XFF Extraction (Anti-Spoofing)
Attackers routinely inject forged `X-Forwarded-For` headers (e.g., `X-Forwarded-For: 10.0.0.5` to spoof an internal IP, or rotating random leftmost IPs to evade per-IP thresholds). Both `ARTEX-01`, `ARTEX-05`, and the dashboard capture the **entire** XFF hop list, strip trusted proxies/LBs/Cloud WAF egress CIDRs (`artex_shared_proxy_regex`) via `mvmap()`, and select the **rightmost untrusted hop** (`mvindex(untrusted_xff, -1)`). Be sure to include your Cloud WAF/CDN egress CIDRs alongside your LB/K8s NAT ranges in `detections/macros.conf`.

### 3. Strict Word-Boundary Regexes (`ARTEX-05`)
Naive substring matching on `artex` or `oast.` generates massive false-positive floods on production web/NGFW logs (for example: `/images/cookie-toast.png`, `/page_cleartext.php`, or domain alerts like `startex-demo.example`). Every signature in this kit enforces strict boundaries (`(?i)(^|[^a-z])artex\b` and `\.oast\.(pro|live|site|online|fun|me)`).

### 3. Mandatory Host-Side User Attribution Guardrail (`ARTEX-04`)
NGFW User-ID metadata on multi-user servers or gateways frequently misattributes traffic. `ARTEX-04` and the dashboard explicitly distinguish `VERIFIED_OS` (host OS process effective user / `auditd` `uid` & `auid`) from `UNVERIFIED_META`. Never escalate or attribute an incident to an individual based solely on `UNVERIFIED_META`.
