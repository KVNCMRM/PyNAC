# API Reference

PyNAC provides a REST API via Django REST Framework for integration with external tools like FreeRADIUS, monitoring systems, and automation scripts.

## Base URL
`http://<pynac-server-ip>:8000/api/`

## Authentication
(Future: Token-based authentication or API Keys)

## Endpoints

### 1. Radius Post-Authentication
Determines access policies for a device after it attempts to authenticate.

- **URL**: `POST /radius/post-auth/`
- **Request Body**:
  ```json
  {
    "mac_address": "AA:BB:CC:DD:EE:FF",
    "switch_ip": "10.0.0.1",
    "port": "Gig0/1",
    "username": "jdoe" (Optional)
  }
  ```
- **Response (Accept)**:
  - **Status**: `200 OK`
  - **Body**:
    ```json
    {
      "control:Auth-Type": "Accept",
      "reply:Tunnel-Type": "VLAN",
      "reply:Tunnel-Medium-Type": "IEEE-802",
      "reply:Tunnel-Pvt-Group-ID": "10"
    }
    ```
- **Response (Reject)**:
  - **Status**: `200 OK`
  - **Body**:
    ```json
    {
      "control:Auth-Type": "Reject"
    }
    ```

### 3. IDS/IPS Alert Webhook
Receives Snort or Suricata alerts and auto-quarantines critical threats.

- **URL**: `POST /api/ids/alert/`
- **Request Body**:
  ```json
  {
    "src_ip": "10.0.0.50",
    "signature": "ET MALWARE Beacon C2",
    "severity": 1
  }
  ```
- **Response**:
  ```json
  {
    "status": "processed",
    "action": "quarantine",
    "device": "AA:BB:CC:DD:EE:FF"
  }
  ```

> `severity` values: **1** = Critical (auto-quarantine), **2** = Medium, **3** = Low

### 4. Device & Switch List (Planned)
- `GET /visibility/devices/` — All discovered devices
- `GET /core/switches/` — All managed switches
