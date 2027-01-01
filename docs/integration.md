# Integration Guide

This guide explains how to connect PyNAC with your network infrastructure and authentication servers.

## 1. FreeRADIUS Integration

PyNAC acts as a dynamic policy server for FreeRADIUS.

### Endpoint
- **URL**: `http://<pynac-ip>:8000/api/radius/post-auth/`
- **Method**: `POST`
- **Auth**: Token-based authentication (recommended).

### FreeRADIUS Configuration (rlm_rest)
Add the following to your `rlm_rest` configuration:
```conf
rest {
    post-auth {
        uri = "http://<pynac-ip>:8000/api/radius/post-auth/"
        method = "post"
        body = "json"
        data = '{"mac_address": "%{User-Name}", "switch_ip": "%{NAS-IP-Address}", "port": "%{NAS-Port-Id}"}'
    }
}
```

## 2. Switch Integration (SNMP)

PyNAC supports multiple vendors via NAPALM and PySNMP.

### Steps:
1. Navigate to **Admin Panel > Core > Switches**.
2. Add a new Switch.
3. Select the **Vendor** (Cisco IOS, HP ProCurve, etc.).
4. Provide the **Credentials** (Read-Only SNMP community).
5. PyNAC will automatically start scanning the MAC table on the configured interval.

## 3. Windows Device Integration (WMI/WinRM)

To assess the compliance of Windows devices, PyNAC uses WinRM.

### Requirements:
- Windows devices must have WinRM enabled: `winrm quickconfig`.
- PyNAC needs a Service Account with administrative privileges (for software/registry checks).

### Configuration:
- Add the credentials in **Admin Panel > Core > Credentials** (Domain\Username).
- Map the credentials to the appropriate Device Category in the Policy Engine.

---

## 4. IDS/IPS Integration (Snort / Suricata)

PyNAC can auto-quarantine devices based on real-time IDS/IPS alerts.

### REST Webhook (Suricata EVE HTTP)
Configure Suricata to send `eve.json` alerts via `http`:
```yaml
# suricata.yaml
outputs:
  - http-log:
      enabled: yes
      filename: http.log
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            http: yes
            payload: yes
```

Then point to PyNAC:
```
POST http://<pynac-ip>:8888/api/ids/alert/
```

### UDP Syslog (Snort / Barnyard2)
Start the PyNAC syslog listener via management command (coming in Phase 3):
```bash
python3 manage.py listen_ids_syslog --port 5140
```

### Auto-Quarantine Logic
- **Severity 1** (Critical) + keywords like `ET MALWARE`, `BEACON`, `SHELLCODE` → **Instant Port Quarantine**
- Severity 2/3 → **Logged only**, no enforcement

---

## 5. SIEM Integration

PyNAC forwards all enforcement events to your SIEM via:
- **CEF Syslog (UDP port 514)** → Splunk, IBM QRadar, ArcSight
- **REST Webhook** → Elastic SIEM (ECS format), Wazuh

Configure in `pynac/settings.py` (coming in next iteration):
```python
SIEM_HOST    = '192.168.0.200'
SIEM_PORT    = 514
SIEM_WEBHOOK = 'http://elastic:9200/pynac/_doc'
```
