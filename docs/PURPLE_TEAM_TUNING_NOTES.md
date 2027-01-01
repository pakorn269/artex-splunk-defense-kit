# Empirical Purple-Team Tuning Notes: Defending Against ARTEX at Scale

These field notes summarize four real-world detection failures observed while running authorized ARTEX purple-team exercises against enterprise web, Kubernetes, WAF, DNS, and EDR telemetry — and the exact architectural fixes built into this defense kit.

*(All IPs, domains, and hostnames below are anonymized to RFC 5737 / RFC 2606 documentation ranges.)*

---

## Lesson 1: Commercial Cloud WAFs Alone Miss Paced Agentic Recon

**What happened:** During authorized ARTEX testing, thousands of reconnaissance and endpoint discovery requests (`3,500+` HTTP `404`s and `401/403` probes across `1,000+` unique URIs) traversed a production Cloud WAF to reach origin web servers while generating **zero Cloud WAF violation logs**.

**Why:** Most Cloud WAF log feeds emit *policy violation* records rather than full access logs. ARTEX mixes realistic browser User-Agents (`Chrome/124`, `Mozilla/5.0`), lightweight scripting libraries (`curl`, `python-requests`, `Python-urllib`), and framework verification strings (`Mozilla/5.0 (retest-verification)`) across paced requests that stay below signature thresholds.

**Fix implemented (`ARTEX-01` & Tab 1 Behavioral Watch):**
- Never rely solely on WAF violation feeds to detect agentic frameworks.
- Correlate **Origin Web access logs** and **Kubernetes Ingress JSON logs** directly on Tab 1 alongside WAF telemetry, looking for the behavioral fingerprint of **mixed Script + Browser UAs combined with high URI breadth (`UniqueURIs >= 25`) or `404/401/403` recon storms**.

---

## Lesson 2: Multi-IP `X-Forwarded-For` Prefixes Silently Break Default SIEM Parsing

**What happened:** Origin web servers sitting behind both a Cloud WAF and an internal Load Balancer logged lines such as:
```text
10.250.0.10 443 198.51.100.42, 203.0.113.5 - - [30/Dec/2026:10:37:34 +0000] "GET /admin/feed HTTP/1.1" 404 9703 "-" "Mozilla/5.0 ..."
```
Splunk's built-in `access_combined` extraction returned **`NULL`** for `clientip`, `uri`, `status`, and `useragent` on 100% of those rows — making every standard SIEM rule silently blind!

Meanwhile, other servers behind the same Load Balancer logged *only* the LB SNAT IP (`10.250.0.10`) with no `X-Forwarded-For` header at all, causing naive User-Agent rotation rules (`dc(useragent) > 50 by clientip`) to false-positive constantly on the Load Balancer IP.

**Fix implemented:**
- **Right-to-Left Trusted-Hop XFF Extraction (Anti-Spoofing):** Always capture the full `X-Forwarded-For` chain and peel trusted proxies/WAF/LB CIDRs (`artex_shared_proxy_regex`) from **right to left** (`mvmap(...)` + `mvindex(untrusted_xff, -1)`). Never extract the leftmost XFF entry — an attacker can forge `X-Forwarded-For: 10.0.0.5` to spoof `INTERNAL_ENDPOINT` or rotate fake leftmost IPs to evade per-IP thresholds.
- **Short-term SIEM resilience:** Built inline right-to-left `rex` + `mvmap` extraction into all SPL queries plus `hardening/splunk-props/props.conf`, and avoided Splunk's `tostring(null())` trap (which returns the non-null string `"Null"` and breaks `coalesce()`!).
- **Long-term governance:** Added Tab 3 (`Origin Web Real-IP (XFF) Readiness`) to audit every reporting web host into `DIRECT_OR_EXTRACTED_IP`, `XFF_IN_RAW_NEEDS_EXTRACTION`, or `GAP: LB_SNAT_ONLY (NO XFF)`, paired with Nginx/Apache/IIS configuration standards in `hardening/web-logging-xff-standard.md`.

---

## Lesson 3: Catching Compromised Internal Hosts Without Triggering on Internal Developers

**What happened:** An internal developer connected over corporate VPN (`10.99.0.77` in our lab fixture) used an internal AI gateway (`llm-gateway.internal.example`) simultaneously via browser (Edge) and local AI coding CLIs (`Python-urllib`, `Bun`, Node CLI). When the internal LLM backend returned ~25 intermittent HTTP `500` errors across just 7 normal API paths, an early behavioral rule (`ScriptUAs>=5 AND BrowserUAs>=5 AND HTTP5xx>=10`) flagged the developer as `CRITICAL: Agentic Mix`.

**Why blindly excluding all RFC 1918 IPs is the wrong fix:** If an attacker compromises an internal workstation or VPN endpoint and installs ARTEX internally, **100% of their east-west web attacks bypass the Cloud WAF**. Dropping RFC 1918 subnets by default creates a severe lateral-movement blind spot.

**Fix implemented (`V3.2` Zoning + Recon Breadth):**

| Signal | Benign Internal Developer (`10.99.0.77`) | Compromised Internal Host Running ARTEX (`10.99.0.50`) |
|---|---:|---:|
| Excluded by proxy filter? | No (monitored as `INTERNAL_ENDPOINT`) | No (monitored as `INTERNAL_ENDPOINT`) |
| Explicit tool/retest UAs | `0` | `>= 1` (`nuclei`, `retest-verification`, etc.) |
| `UniqueURIs` touched | `7` (normal API paths) | `36 – 1,000+` |
| `HTTP 404 + 401/403` | `< 15` | `30 – 3,500+` |
| `ARTEX-01` verdict | **Ignored (0 FP)** | **`CRITICAL [INTERNAL]: Potential Compromised Endpoint / ARTEX`** |

- Exclude **only shared infrastructure proxies/SNATs** (`artex_shared_proxy_regex`).
- Require **recon breadth** (`UniqueURIs >= 25` or `HTTP 404 + 401/403 >= 30`, and `UniqueURIs >= 20` for 5xx fuzzing) while keeping **1-hit sensitivity** for explicit offensive/retest UAs.

---

## Lesson 4: Always Separate "Attempt" from "Confirmed Execution"

Following the foundational insight from [`papa-anniekey/artex__x_splunk`](https://github.com/papa-anniekey/artex__x_splunk), Tab 2 and `ARTEX-04` pair edge/web attempt logs with two definitive server-side execution layers:
1. **Linux `auditd` (`key=web_exec`):** Captures `execve`/`execveat` syscalls launched by web runtime UIDs (`www-data`, `apache`, `nginx`, container UID `65532`).
2. **EDR Web-Process Telemetry (`HOST_EDR_WEB_PROCESS`):** Flags endpoint alerts spawned by `w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `node`, `java`, or `tomcat`, while strictly separating verified OS user attribution (`VERIFIED_OS`) from unverified NGFW User-ID metadata (`UNVERIFIED_META`).
