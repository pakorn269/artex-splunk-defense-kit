# Synthetic Purple-Team Lab Validation Guide

Use `lab/generate_artex_lab_logs.py` to test every panel in `dashboards/artex_cyberthreat_live_map.json` and all five alerts in `detections/savedsearches.conf` inside a local Splunk instance without exposing any real production data.

## 1. Generate Synthetic Logs

```bash
python3 lab/generate_artex_lab_logs.py --out lab/output
```

This creates six log files using RFC 5737 / RFC 2606 documentation IPs and domains covering **4 True-Positive attack scenarios** and **2 True-Negative false-positive regression checks**:

| Scenario | Test IP / Entity | Expected Dashboard & Alert Behavior |
|---|---|---|
| **A. External ARTEX WAF-Bypass (+ XFF Spoof Test)** | `198.51.100.42` *(forging `10.0.0.5` & `spoofed.example`)* | Triggers `ARTEX-01` & Tab 1 `CRITICAL: Agentic Mix` as `EXTERNAL` — forged leftmost `10.0.0.5` is stripped by right-to-left XFF peeling and **must NOT** appear as `INTERNAL_ENDPOINT` |
| **B. Compromised Internal Endpoint** | `10.99.0.50` | Triggers `ARTEX-01` & Tab 1 **`CRITICAL [INTERNAL]: Potential Compromised Endpoint / ARTEX`** + `ARTEX-03` (`a1b2c3.oast.online`) |
| **C. Benign Internal Dev (FP Test)** | `10.99.0.77` | **Must NOT trigger** `ARTEX-01` / Tab 1 (simulates a developer hitting an internal LLM gateway with Edge + `Python-urllib` experiencing backend 500s across 7 URIs) |
| **D. Edge WAF Multi-Vector + Passive** | `192.0.2.88` | Triggers `ARTEX-02` & populates Tab 1 Multi-Vector WAF table + P1/P2 Passive Hardening Queue |
| **E. Authorized DAST Allowlist (FP Test)** | `10.99.1.10` (`fortify-oast.net`) | Classified as `ALLOWLISTED_AUTHORIZED_DAST` (does not increment Unexpected OAST KPI or fire `ARTEX-03`) |
| **F. Confirmed Host Execution** | `web-prod-01.example.com` + `uid=33` | Triggers `ARTEX-04` (`HOST_EDR_WEB_PROCESS` + `LINUX_AUDITD_WEB_EXEC`) while excluding benign `startexmarketing.example` via word-boundary regex |

## 2. Ingest into a Lab Splunk Instance

First create the default lab indexes (`waf`, `web`, `k8s_ingress`, `dns`, `edr`, `linux_audit`) and deploy `detections/macros.conf` + `hardening/splunk-props/props.conf`, then load each file:

```bash
splunk add oneshot lab/output/web_access_combined.log      -index web         -sourcetype access_combined           -host web-edge-01
splunk add oneshot lab/output/k8s_ingress_controller.jsonl -index k8s_ingress -sourcetype kube:container:controller -host k8s-ingress-01
splunk add oneshot lab/output/waf_events.jsonl             -index waf         -sourcetype artex:waf:json            -host waf-cloud-01
splunk add oneshot lab/output/bind_dns_query.log           -index dns         -sourcetype isc:bind:query            -host dns-rec-01
splunk add oneshot lab/output/edr_ngfw_alerts.jsonl        -index edr         -sourcetype artex:edr:alert           -host edr-console-01
splunk add oneshot lab/output/linux_audit.log              -index linux_audit -sourcetype linux_audit               -host web-edge-01
```

Open **Cyberthreat Live Map — ARTEX & Agentic AI Threat Monitoring** (`Last 24 hours`) and confirm all panels render cleanly.
