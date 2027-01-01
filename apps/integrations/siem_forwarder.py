import logging
import socket
import json
import datetime
from apps.core.models import Log

logger = logging.getLogger(__name__)


class SIEMForwarder:
    """
    Forwards PyNAC events to an external SIEM system.

    Supported methods:
      1. Syslog (CEF / RFC-5424) over UDP  → forward_syslog()
      2. REST/Webhook push                  → forward_webhook()
    """

    CEF_HEADER = "CEF:0|PyNAC|NetworkAccessControl|1.0"

    def __init__(self, siem_host: str, siem_port: int = 514, webhook_url: str = None):
        self.siem_host   = siem_host
        self.siem_port   = siem_port
        self.webhook_url = webhook_url

    # ── Syslog / CEF ──────────────────────────────────────────────────────
    def forward_syslog(self, log_entry: Log):
        """Sends a PyNAC Log as a CEF-formatted UDP syslog message."""
        cef_extension = (
            f"start={log_entry.timestamp.isoformat()} "
            f"act={log_entry.action_taken} "
            f"msg={log_entry.message.replace('|', '-')} "
            f"dvc={log_entry.switch.ip_address if log_entry.switch else 'unknown'} "
            f"dst={log_entry.device.ip_address if log_entry.device else 'unknown'} "
            f"dhost={log_entry.device.hostname if log_entry.device else 'unknown'} "
            f"dmac={log_entry.device.mac_address if log_entry.device else 'unknown'}"
        )

        severity_map = {
            'IDS_QUARANTINE': 9,
            'PORT_SHUTDOWN':  8,
            'VLAN_ASSIGN':    5,
            'DISCOVERY':      3,
            'IDS_ALERT':      6,
        }
        severity = severity_map.get(log_entry.action_taken, 3)

        cef_msg = f"{self.CEF_HEADER}|{log_entry.action_taken}|PyNAC Event|{severity}|{cef_extension}"

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(cef_msg.encode('utf-8'), (self.siem_host, self.siem_port))
            sock.close()
            logger.info(f"[SIEM] CEF forwarded to {self.siem_host}:{self.siem_port}")
        except Exception as e:
            logger.error(f"[SIEM] Syslog forward failed: {e}")

    # ── REST / Webhook ─────────────────────────────────────────────────────
    def forward_webhook(self, log_entry: Log):
        """Pushes a JSON payload to a SIEM REST endpoint (Elastic, Splunk HEC, Wazuh)."""
        if not self.webhook_url:
            logger.warning("[SIEM] No webhook URL configured.")
            return

        import requests
        payload = {
            "@timestamp":   log_entry.timestamp.isoformat(),
            "action":       log_entry.action_taken,
            "message":      log_entry.message,
            "device": {
                "mac":      log_entry.device.mac_address if log_entry.device else None,
                "ip":       log_entry.device.ip_address  if log_entry.device else None,
                "hostname": log_entry.device.hostname    if log_entry.device else None,
                "status":   log_entry.device.status      if log_entry.device else None,
            },
            "switch": {
                "name":     log_entry.switch.name       if log_entry.switch else None,
                "ip":       log_entry.switch.ip_address if log_entry.switch else None,
            },
            "source": "PyNAC",
        }

        try:
            resp = requests.post(self.webhook_url, json=payload, timeout=5)
            resp.raise_for_status()
            logger.info(f"[SIEM] Webhook pushed → {self.webhook_url} ({resp.status_code})")
        except Exception as e:
            logger.error(f"[SIEM] Webhook push failed: {e}")
