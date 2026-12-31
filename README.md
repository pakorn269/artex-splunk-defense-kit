# ARTEX & Agentic AI Splunk Defense Kit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Splunk Enterprise](https://img.shields.io/badge/Splunk-Dashboard%20Studio%209.4%2B%20%2F%2010.x-brightgreen.svg)](dashboards/artex_cyberthreat_live_map.json)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1595%20%7C%20T1190%20%7C%20T1505.003-red.svg)](detections/DETECTION_CATALOG.md)

An open-source, purple-team-validated **Splunk Detection, Cyberthreat Live Map Dashboard, and Hardening Kit** designed to defend enterprise environments against **ARTEX** and other **Agentic AI Offensive Frameworks (AOFs)** (e.g., campaigns tracked as Storm-3358).

> **Why this kit exists:** Autonomous offensive AI agents compress reconnaissance, vulnerability discovery, exploitation, and lateral movement from days into minutes — and routinely **bypass Cloud WAF violation logs** by pacing requests and blending spoofed browser User-Agents with scripting tools. This repository ships turnkey, macro-parameterized Splunk detections, a 3-tab Cyberthreat Live Map dashboard, Linux `auditd` / `X-Forwarded-For` hardening configs, and a synthetic purple-team log generator so blue teams can deploy and validate coverage in minutes.

---

## Dashboard Preview (Sanitized Mockup — Synthetic RFC 5737 Lab Data)

> All IP addresses (`198.51.100.42`, `192.0.2.88`, `203.0.113.19`, `10.99.0.50`) and domains (`*.example.com`) shown below are 100% synthetic RFC 5737 / RFC 2606 mockups matching `lab/generate_artex_lab_logs.py`.

### Tab 1 — Live Threat Map & Command
![Cyberthreat Live Map Tab 1 Preview](docs/images/cyberthreat-live-map-tab1.png)

### Tab 2 — Execution Corroboration & NGFW
![Execution Corroboration Tab 2 Preview](docs/images/execution-corroboration-tab2.png)

### Tab 3 — Telemetry Readiness & Playbook
![Telemetry Readiness Tab 3 Preview](docs/images/telemetry-readiness-tab3.png)

---

## Detection Architecture

```mermaid
flowchart LR
    subgraph Perimeter["1. Perimeter & Origin Telemetry"]
        WAF["Edge / Cloud WAF<br/>(Passive vs. Blocked)"]
        WEB["Origin Web Servers<br/>(Nginx / Apache / IIS + XFF)"]
        K8S["Kubernetes Ingress<br/>(Controller / Envoy JSON)"]
        DNS["Recursive DNS<br/>(OAST / SSRF Callbacks)"]
    end

    subgraph Host["2. Host Execution Corroboration"]
        EDR["EDR / NGFW Alerts<br/>(Web-Process & ARTEX Sigs)"]
        AUDIT["Linux auditd<br/>(execve key=web_exec)"]
    end

    subgraph Splunk["3. Splunk Defense Kit (macros.conf)"]
        MAP["Tab 1: Cyberthreat Live Map<br/>Bubble Map + Choropleth + Live Feed<br/>+ WAF-Bypass Behavioral Watch"]
        CORR["Tab 2: Execution Corroboration<br/>Attempt vs. Confirmed RCE<br/>+ Verified OS Attribution"]
        READY["Tab 3: Telemetry Readiness<br/>XFF Gaps + auditd Coverage<br/>+ SOC Playbook"]
        ALERTS["5 Scheduled Alerts<br/>(ARTEX-01 through ARTEX-05)"]
    end

    WAF --> MAP
    WEB --> MAP
    K8S --> MAP
    DNS --> MAP
    WEB --> CORR
    K8S --> CORR
    DNS --> CORR
    EDR --> CORR
    AUDIT --> CORR
    WEB --> READY
    AUDIT --> READY
    Perimeter --> ALERTS
    Host --> ALERTS
```

---

## Key Capabilities & Purple-Team Differentiators

1. **Cyberthreat Live Map Dashboard (`dashboards/artex_cyberthreat_live_map.json`)**
   - **Tab 1 — `Live Threat Map & Command`:** 5-card semantic KPI strip, interactive **Global Cyberthreat Live Map** (`splunk.map` bubble clusters using Splunk built-in tiles — no external API keys required), **Live Attack Stream** ticker, offline-safe **World Choropleth Heatmap** (`geo://default/world`), drag-to-zoom **15-minute Attack Velocity Timeline**, **WAF-Bypass Behavioral Watch**, **Multi-Vector WAF Attackers**, and a **P1–P4 Passive-Mode Hardening Queue**.
   - **Tab 2 — `Execution Corroboration & NGFW`:** Separates *attempts* from *confirmed host execution* via EDR web-process alerts (`w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `node`, `java`), explicit NGFW `ARTEX` signatures (word-boundary matched), Linux `auditd` `web_exec` syscalls, and outbound OAST/SSRF DNS callbacks.
   - **Tab 3 — `Telemetry Readiness & Playbook`:** Automated 24h audit identifying web servers logging only Load Balancer SNAT IPs (`GAP: LB_SNAT_ONLY`), hosts with broken XFF parsing (`XFF_IN_RAW_NEEDS_EXTRACTION`), and Linux web servers missing `auditd` (`GAP: WEB HOST MISSING AUDITD`).
   - **100% English · Light & Dark Mode Ready** (Splunk Enterprise 9.4+ / 10.x responsive 1200-unit grid contract).
2. **Catching Both External Attackers & Compromised Internal Endpoints Without Dev Noise**
   - Never blindly hides RFC 1918 subnets (which would create an east-west blind spot if an internal endpoint is compromised and runs ARTEX).
   - Excludes only shared infrastructure SNAT proxies (`artex_shared_proxy_regex`), labels `EXTERNAL` vs. `INTERNAL_ENDPOINT`, and enforces recon-breadth guardrails (`UniqueURIs >= 25` or `HTTP 404 + 401/403 >= 30`) to eliminate internal developer AI-CLI / 5xx false positives. See [docs/PURPLE_TEAM_TUNING_NOTES.md](docs/PURPLE_TEAM_TUNING_NOTES.md).
3. **Resilient Multi-IP `X-Forwarded-For` Parsing**
   - Recovers real client IPs, URIs, HTTP status codes, and User-Agents directly from raw logs even when Cloud WAF + Load Balancer prefixes break Splunk's default `access_combined` extraction.
4. **Turnkey Alerts, Hardening Rules & Reproducible Lab Generator**
   - 5 MITRE ATT&CK-mapped alerts (`detections/savedsearches.conf`) controlled by a single `detections/macros.conf`.
   - Production Linux `auditd` rules (`hardening/linux-auditd/50-web-exec.rules`) and Nginx/Apache/IIS XFF + log-forging hardening guides.
   - Zero-dependency Python synthetic log generator (`lab/generate_artex_lab_logs.py`) testing both True Positives and False-Positive guardrails.

---

## Repository Contents

| Path | Description |
|---|---|
| `dashboards/artex_cyberthreat_live_map.json` | 3-tab Splunk Dashboard Studio JSON (Cyberthreat Live Map, Execution Corroboration, Telemetry Readiness) |
| `detections/macros.conf` | Single-file index, sourcetype, shared-proxy CIDR, and DAST OAST allowlist configuration |
| `detections/savedsearches.conf` | 5 scheduled Splunk alerts (`ARTEX-01` – `ARTEX-05`) with suppression/throttling |
| `detections/DETECTION_CATALOG.md` | MITRE ATT&CK mapping, thresholds, and tuning notes for each detection |
| `hardening/linux-auditd/50-web-exec.rules` | Kernel `execve`/`execveat` auditd rules for `www-data`, `apache`, `nginx`, container UID `65532`, and interactive `user_exec` |
| `hardening/web-logging-xff-standard.md` | Nginx (`real_ip` + `escape=default`), Apache (`mod_remoteip`), and IIS XFF logging standards |
| `hardening/splunk-props/props.conf` | Resilient Splunk field extraction for reverse-proxy prefixed access logs and JSON feeds |
| `lab/generate_artex_lab_logs.py` | Synthetic purple-team log generator (RFC 5737 safe) to validate all panels & alerts in 5 minutes |
| `docs/PURPLE_TEAM_TUNING_NOTES.md` | Field writeup of 4 real-world detection engineering lessons learned against ARTEX |
| `docs/images/` | Sanitized Dark-Mode dashboard preview mockups (synthetic RFC 5737 lab data) |
| `AGENTS.md` | Contributor & AI coding agent operating guidelines and OpSec rules |

---

## Quick Start (5-Minute Deployment)

### 1. Configure Macros & Field Extractions
Copy `detections/macros.conf` and `hardening/splunk-props/props.conf` into your Splunk security app's `local/` directory (e.g., `$SPLUNK_HOME/etc/apps/search/local/`), edit the 8 macros in `macros.conf` to match your organization's indexes/sourcetypes and shared proxy CIDRs, and reload Splunk configs (`| extract reload=true` or restart).

### 2. Import the Cyberthreat Live Map Dashboard
1. In Splunk Web, go to **Search & Reporting → Dashboards → Create New Dashboard**.
2. Set **Title:** `Cyberthreat Live Map — ARTEX & Agentic AI Threat Monitoring`, **ID:** `artex_cyberthreat_live_map`, and choose **Dashboard Studio → Grid**.
3. Open **Edit → Source (`</>`)**, paste the full contents of `dashboards/artex_cyberthreat_live_map.json`, and click **Save**.
4. *(Tip)* Switch Splunk Web to **Dark Theme** for the sharpest Cyberthreat Live Map SOC wallboard contrast (Light Theme is equally supported).

### 3. Deploy Alerts & Hardening
- Review and enable alerts from `detections/savedsearches.conf` (all ship with `disabled = 1` so you can validate baselines before paging SOC).
- Deploy `hardening/linux-auditd/50-web-exec.rules` to public-facing Linux web servers following `hardening/linux-auditd/README.md`.
- Want to test in a clean lab first? Follow [lab/README.md](lab/README.md) to generate and ingest synthetic test telemetry in under 5 minutes.

---

## Acknowledgments & Credits

- Inspired by the foundational open-source ARTEX telemetry & `auditd` corroboration research in [`papa-anniekey/artex__x_splunk`](https://github.com/papa-anniekey/artex__x_splunk) (MIT License).
- Informed by public defensive advisories on weaponized Agentic Offensive Frameworks (ARTEX / Storm-3358) and empirical blue-team/purple-team validation in enterprise Splunk environments.

## License

Released under the [MIT License](LICENSE). Strictly for authorized defensive monitoring, security research, and blue-team readiness.
