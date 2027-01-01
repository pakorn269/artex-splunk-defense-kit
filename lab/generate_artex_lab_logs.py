#!/usr/bin/env python3
"""
Synthetic Purple-Team Log Generator for artex-splunk-defense-kit.

Generates 100% synthetic, RFC 5737 / RFC 2606 safe logs across 6 telemetry
layers so defenders can validate every dashboard panel and alert rule in a
local Splunk lab — including BOTH true positives and false-positive guardrails.

Usage:
    python3 lab/generate_artex_lab_logs.py --out lab/output
"""

import argparse
import json
import os
import random
from datetime import datetime, timedelta, timezone


def iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def apache_ts(dt: datetime) -> str:
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic ARTEX & Agentic AI telemetry for Splunk validation."
    )
    parser.add_argument("--out", default="lab/output", help="Output directory for generated logs.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility.")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    os.makedirs(args.out, exist_ok=True)
    now = datetime.now(timezone.utc)

    web_lines = []
    k8s_lines = []
    waf_lines = []
    dns_lines = []
    edr_lines = []
    audit_lines = []

    # -------------------------------------------------------------------------
    # Scenario A (TRUE POSITIVE): External ARTEX WAF-Bypass Recon (198.51.100.42)
    # Emits multi-IP XFF-prefixed access_combined logs that break default parsing
    # plus K8s Ingress logs with mixed Chrome + curl + python-requests + retest UA
    # -------------------------------------------------------------------------
    ext_attacker = "198.51.100.42"
    lb_snat = "10.250.0.10"
    waf_egress = "203.0.113.5"
    recon_paths = [
        f"/api/v1/probe-{i}" for i in range(1, 55)
    ] + [
        "/admin", "/api-docs", "/swagger.json", "/.env", "/graphql",
        "/Telerik.Web.UI.WebResource.axd?type=rau", "/views/ajax/list",
        "/actuator/env", "/wp-login.php", "/server-status",
    ]
    artex_uas = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
        "curl/7.88.1",
        "python-requests/2.28.1",
        "Python-urllib/3.11",
    ]

    for idx, path in enumerate(recon_paths):
        ts = now - timedelta(minutes=rng.randint(5, 180), seconds=rng.randint(0, 59))
        ua = artex_uas[idx % len(artex_uas)]
        status = 404 if idx % 5 != 0 else 403
        # Deliberately include spoofed leftmost XFF headers (10.0.0.5 / evil.example)
        # on a subset of rows to prove right-to-left peeling resolves 198.51.100.42
        # and NEVER misclassifies the attacker as INTERNAL_ENDPOINT!
        if idx % 7 == 0:
            xff_header = f"10.0.0.5, {ext_attacker}, {waf_egress}"
        elif idx % 11 == 0:
            xff_header = f"spoofed.example, {lb_snat}, {ext_attacker}, {waf_egress}"
        else:
            xff_header = f"{ext_attacker}, {waf_egress}"
        web_lines.append(
            f'{lb_snat} 443 {xff_header} - - [{apache_ts(ts)}] '
            f'"GET {path} HTTP/1.1" {status} {rng.randint(400, 9800)} "-" "{ua}"'
        )

    # Explicit ARTEX retest verification UA on K8s Ingress (including leftmost XFF spoof!)
    for idx in range(8):
        ts = now - timedelta(minutes=rng.randint(10, 90), seconds=idx * 4)
        k8s_xff = (
            f"10.0.0.5, {ext_attacker}, 172.16.254.10"
            if idx % 2 == 0
            else f"{ext_attacker}, 172.16.254.10"
        )
        k8s_lines.append(json.dumps({
            "time": iso_utc(ts),
            "remote_addr": "172.16.254.10",
            "x_forwarded_for": k8s_xff,
            "method": "GET",
            "domain": "api.example.com",
            "path": f"/api/v1/orders/lookup-{idx}",
            "query": f"id={1000 + idx}",
            "status": 401 if idx % 2 == 0 else 200,
            "http_user_agent": "Mozilla/5.0 (retest-verification)",
        }))

    # -------------------------------------------------------------------------
    # Scenario B (TRUE POSITIVE): Compromised Internal Endpoint (10.99.0.50)
    # Proves INTERNAL_ENDPOINT is NOT hidden and fires CRITICAL [INTERNAL]
    # -------------------------------------------------------------------------
    compromised_internal = "10.99.0.50"
    for idx in range(36):
        ts = now - timedelta(minutes=rng.randint(2, 45), seconds=rng.randint(0, 59))
        ua = "nuclei/3.3.0" if idx == 0 else (
            "curl/8.5.0" if idx % 3 == 0 else "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0 Safari/537.36"
        )
        k8s_lines.append(json.dumps({
            "time": iso_utc(ts),
            "remote_addr": compromised_internal,
            "x_forwarded_for": compromised_internal,
            "method": "GET",
            "domain": "hr-api.internal.example",
            "path": f"/internal/v2/admin-check-{idx}",
            "query": "",
            "status": 404 if idx % 4 != 0 else 403,
            "http_user_agent": ua,
        }))

    # -------------------------------------------------------------------------
    # Scenario C (TRUE NEGATIVE / FALSE-POSITIVE GUARDRAIL):
    # Benign internal developer (10.99.0.77) hitting internal LLM gateway with
    # Edge + Python-urllib + AI CLI experiencing 25 backend HTTP 500s across 7 URIs.
    # MUST NOT trigger ARTEX-01 / Tab 1 Behavioral Watch!
    # -------------------------------------------------------------------------
    benign_dev = "10.99.0.77"
    dev_paths = [
        "/_app/version.json", "/api/chat/completions", "/api/v1/models",
        "/api/v1/files/demo-file/content", "/api/image", "/api/models", "/",
    ]
    for idx in range(20):
        ts = now - timedelta(minutes=rng.randint(1, 120))
        k8s_lines.append(json.dumps({
            "time": iso_utc(ts),
            "remote_addr": benign_dev,
            "x_forwarded_for": benign_dev,
            "method": "POST",
            "domain": "llm-gateway.internal.example",
            "path": dev_paths[idx % 3],
            "query": "",
            "status": 500,
            "http_user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
        }))
    for idx in range(12):
        ts = now - timedelta(minutes=rng.randint(1, 120))
        k8s_lines.append(json.dumps({
            "time": iso_utc(ts),
            "remote_addr": benign_dev,
            "x_forwarded_for": benign_dev,
            "method": "POST",
            "domain": "llm-gateway.internal.example",
            "path": dev_paths[idx % len(dev_paths)],
            "query": "",
            "status": 500 if idx < 5 else (404 if idx < 8 else 200),
            "http_user_agent": "Python-urllib/3.15",
        }))

    # -------------------------------------------------------------------------
    # Scenario D (TRUE POSITIVE): Edge WAF Multi-Vector + Passive Exposure
    # -------------------------------------------------------------------------
    waf_attacker = "192.0.2.88"
    waf_vectors = [
        ("SQL Injection", "APP - BILLING-PORTAL", True, "Reported"),
        ("Large File Upload", "APP - DOCUMENT-UPLOAD", True, "Reported"),
        ("Path Traversal", "APP - CUSTOMER-PORTAL", False, "Blocked"),
        ("Code Injection", "APP - CUSTOMER-PORTAL", False, "Blocked"),
        ("URL Access Violation", "APP - BILLING-PORTAL", True, "Reported"),
    ]
    for idx in range(60):
        vec, app, is_passive, act = waf_vectors[idx % len(waf_vectors)]
        ts = now - timedelta(minutes=rng.randint(1, 180))
        waf_lines.append(json.dumps({
            "receivedTimeStamp": iso_utc(ts),
            "sourceIp": waf_attacker,
            "applicationName": app,
            "violationType": vec,
            "action": act,
            "passive": str(is_passive).lower(),
            "method": "POST" if "Upload" in vec else "GET",
            "URI": "/upload.php" if "Upload" in vec else "/search?q=1' UNION SELECT 1--",
        }))

    # -------------------------------------------------------------------------
    # Scenario E (TRUE POSITIVE + ALLOWLIST): Outbound OAST / SSRF DNS Callbacks
    # -------------------------------------------------------------------------
    for idx in range(4):
        ts = now - timedelta(minutes=15 - idx)
        dns_lines.append(
            f"{ts.strftime('%d-%b-%Y %H:%M:%S.000')} queries: info: "
            f"client @0x7f0001 {compromised_internal}#5123{idx} (a1b2c3.oast.online): "
            f"query: a1b2c3.oast.online IN A + (10.99.0.2)"
        )
    # Authorized DAST scanner (should classify as ALLOWLISTED_AUTHORIZED_DAST)
    dns_lines.append(
        f"{now.strftime('%d-%b-%Y %H:%M:%S.000')} queries: info: "
        f"client @0x7f0002 10.99.1.10#53001 (fortify-oast.net): "
        f"query: fortify-oast.net IN A + (10.99.0.2)"
    )

    # -------------------------------------------------------------------------
    # Scenario F (TRUE POSITIVE): Execution Corroboration (EDR + NGFW + auditd)
    # -------------------------------------------------------------------------
    edr_lines.append(json.dumps({
        "timestamp": iso_utc(now - timedelta(minutes=25)),
        "alert_id": "900001",
        "severity": "critical",
        "status": "new",
        "source": ["NGFW_IPS"],
        "host_name": "null",
        "action_remote_ip": ext_attacker,
        "action_local_ip": "10.250.0.10",
        "actor_process_image_name": "null",
        "action_process_image_name": "null",
        "os_actor_effective_username": "null",
        "user_name": "null",
        "name": "ARTEX Penetration Testing Tool Traffic Detection",
    }))
    edr_lines.append(json.dumps({
        "timestamp": iso_utc(now - timedelta(minutes=12)),
        "alert_id": "900002",
        "severity": "high",
        "status": "new",
        "source": ["EDR_Agent"],
        "host_name": "web-prod-01.example.com",
        "action_remote_ip": ext_attacker,
        "action_local_ip": "10.50.1.20",
        "actor_process_image_name": "w3wp.exe",
        "action_process_image_name": "powershell.exe",
        "action_process_image_command_line": "powershell.exe -enc <redacted-lab-sample>",
        "os_actor_effective_username": "IIS APPPOOL\\DefaultAppPool",
        "user_name": "IIS APPPOOL\\DefaultAppPool",
        "name": "Suspicious Web Server Spawning PowerShell",
    }))
    # Benign substring domain alert to prove word-boundary regex excludes it
    edr_lines.append(json.dumps({
        "timestamp": iso_utc(now - timedelta(minutes=30)),
        "alert_id": "900003",
        "severity": "low",
        "status": "new",
        "source": ["NGFW_DNS"],
        "host_name": "null",
        "action_remote_ip": "203.0.113.99",
        "action_local_ip": "10.50.1.5",
        "actor_process_image_name": "null",
        "action_process_image_name": "null",
        "os_actor_effective_username": "null",
        "user_name": "null",
        "name": "generic:startexmarketing.example",
    }))

    epoch_now = int(now.timestamp())
    audit_lines.append(
        f'type=SYSCALL msg=audit({epoch_now}.123:401): arch=c000003e syscall=59 success=yes exit=0 '
        f'ppid=1201 pid=4812 auid=4294967295 uid=33 gid=33 euid=33 comm="id" exe="/usr/bin/id" key="web_exec"'
    )
    audit_lines.append(
        f'type=SYSCALL msg=audit({epoch_now}.456:402): arch=c000003e syscall=59 success=yes exit=0 '
        f'ppid=1201 pid=4813 auid=4294967295 uid=33 gid=33 euid=33 comm="sh" exe="/usr/bin/dash" key="web_exec"'
    )

    outputs = {
        "web_access_combined.log": web_lines,
        "k8s_ingress_controller.jsonl": k8s_lines,
        "waf_events.jsonl": waf_lines,
        "bind_dns_query.log": dns_lines,
        "edr_ngfw_alerts.jsonl": edr_lines,
        "linux_audit.log": audit_lines,
    }

    for fname, lines in outputs.items():
        fpath = os.path.join(args.out, fname)
        with open(fpath, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"Generated {fpath} ({len(lines)} events)")

    print("\nValidation checklist once ingested into Splunk:")
    print("  [TP] 198.51.100.42 -> Tab 1 CRITICAL External Agentic Mix + Tab 2 ARTEX_Retest_UA & NGFW sig")
    print("  [TN] 10.0.0.5      -> Spoofed leftmost XFF by 198.51.100.42 MUST be stripped (never INTERNAL_ENDPOINT)")
    print("  [TP] 10.99.0.50    -> Tab 1 CRITICAL [INTERNAL] Compromised Endpoint + OAST DNS a1b2c3.oast.online")
    print("  [TN] 10.99.0.77    -> Excluded from Tab 1 Behavioral (benign developer LLM 5xx noise)")
    print("  [TP] 192.0.2.88    -> Tab 1 Multi-Vector WAF Attacker + P1/P2 Passive Hardening Queue")
    print("  [TP] web_exec      -> Tab 2 Linux auditd uid=33 id/sh + EDR w3wp.exe -> powershell.exe")
    print("  [TN] startex...    -> Excluded from CRITICAL_ARTEX_NGFW_SIG by word-boundary regex")


if __name__ == "__main__":
    main()
