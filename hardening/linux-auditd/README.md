# Linux `auditd` Hardening: Separating Attempts from Confirmed RCE

Access logs and WAF logs only prove an attacker **attempted** to exploit a web server. To prove whether command injection, deserialization, or a file-upload webshell **actually executed on the server**, kernel-level `execve`/`execveat` auditing via `auditd` is one of the highest-signal, lowest-overhead controls available.

## 1. Verify Web Runtime UIDs on Your Server

Before deploying `50-web-exec.rules`, confirm which UID runs your web/app worker processes:

```bash
ps -eo user,uid,comm | grep -E 'nginx|apache|httpd|php-fpm|node|java|gunicorn|uvicorn' | sort -u
```

Update or add `-F uid=<UID>` entries in `50-web-exec.rules` if your distro assigns a different UID (common examples: `www-data=33`, `apache=48`, `nginx=101/998/999`, `tomcat=91`, distroless `nonroot=65532`).

## 2. Enable Enriched Audit Format & Load Rules

In `/etc/audit/auditd.conf`, ensure enriched metadata is enabled so usernames and paths are resolved cleanly at log time:

```ini
log_format = ENRICHED
```

Copy the rule file and load it:

```bash
sudo cp 50-web-exec.rules /etc/audit/rules.d/50-web-exec.rules
sudo augenrules --load
sudo auditctl -l | grep -E 'web_exec|user_exec'
```

## 3. Forward `/var/log/audit/audit.log` to Splunk

Add an input stanza on the Splunk Universal Forwarder (`inputs.conf`):

```ini
[monitor:///var/log/audit/audit.log]
disabled = false
index = linux_audit
sourcetype = linux_audit
```

## 4. Validate Safely

Trigger a harmless command as the web user in a staging environment (or run `lab/generate_artex_lab_logs.py`) and verify it appears in Splunk under `type=SYSCALL key=web_exec`:

```bash
sudo -u www-data /usr/bin/id
sudo ausearch -k web_exec -ts recent
```

> **Credit:** The `web_exec` / `user_exec` auditd corroboration pattern was inspired by [`papa-anniekey/artex__x_splunk`](https://github.com/papa-anniekey/artex__x_splunk) and extended here for enterprise Linux/container web fleets.
