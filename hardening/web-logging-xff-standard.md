# Web Server Logging Standard: Preserving Real Client IPs (`X-Forwarded-For`) & Preventing Log Forging

During real-world purple-team validation against ARTEX behind enterprise Cloud WAFs and Load Balancers, two telemetry failures repeatedly blinded SIEM detections:

1. **LB SNAT-Only Logging:** Origin web servers logged only the Load Balancer SNAT IP (`clientip = 10.250.0.10`), collapsing all external attackers into a single internal IP and breaking UA-rotation, 404-burst, and geolocation tracking.
2. **Broken SIEM Field Extraction on Multi-IP XFF Prefixes:** Custom log formats that prepend `<lb_ip> <port> <client_ip>, <waf_ip>` cause Splunk's default `access_combined` extraction to return **`NULL`** for `clientip`, `uri`, `status`, and `useragent`.

Use the standards below so every origin web server produces clean, SIEM-ready logs.

---

## 1. Nginx (Recommended: `ngx_http_realip_module` + Log-Forging Escape)

Configure trusted proxy/LB/WAF CIDRs so `$remote_addr` resolves to the real external client IP while keeping standard `access_combined` compatibility, AND enable `escape=default` to neutralize `\x0A` newline / `\x22` quote log-forging injections:

```nginx
# Trust ONLY your Load Balancer / Cloud WAF proxy CIDRs (never 0.0.0.0/0!)
set_real_ip_from 10.250.0.0/24;
set_real_ip_from 172.16.254.0/24;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

# Combined-compatible format with trailing structured fields & escape=default
log_format security_combined escape=default
    '$remote_addr - $remote_user [$time_local] '
    '"$request" $status $body_bytes_sent '
    '"$http_referer" "$http_user_agent" '
    'vhost="$host" xff="$http_x_forwarded_for" rt=$request_time';

access_log /var/log/nginx/access.log security_combined;
```

---

## 2. Apache HTTP Server (`mod_remoteip`)

Enable `mod_remoteip` and restrict trusted proxy CIDRs with `RemoteIPInternalProxy`:

```apache
LoadModule remoteip_module modules/mod_remoteip.so

RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 10.250.0.0/24
RemoteIPInternalProxy 172.16.254.0/24

# Use %a (resolved client IP) instead of %h (LB SNAT IP)
LogFormat "%a %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" vhost=\"%v\" xff=\"%{X-Forwarded-For}i\"" security_combined
CustomLog /var/log/apache2/access.log security_combined
```

---

## 3. Microsoft IIS (Enhanced Logging)

In **IIS Manager → Logging → Select Fields → Custom Fields → Add Field**:
- **Field Name:** `X-Forwarded-For`
- **Source Type:** `Request Header`
- **Source:** `X-Forwarded-For`

Also ensure `cs-host` and `cs(User-Agent)` are enabled in W3C fields so Splunk's `ms:iis:auto` sourcetype extracts both virtual host and User-Agent cleanly.

---

## 4. Splunk Fallback (`hardening/splunk-props/props.conf`)

While web teams migrate legacy servers to the formats above, deploy `hardening/splunk-props/props.conf` (and use the resilient `rex` parsing already built into `dashboards/artex_cyberthreat_live_map.json` and `detections/savedsearches.conf`) so multi-IP XFF prefixes are parsed immediately without data loss.
