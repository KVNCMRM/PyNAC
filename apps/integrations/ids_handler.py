import logging
import socket
import json
import datetime
from apps.core.models import Device, Log

logger = logging.getLogger(__name__)


class IDSAlertHandler:
    """
    Receives and processes alerts from IDS/IPS systems (Snort, Suricata).
    Supports two ingestion methods:
      1. REST Webhook  → handled by the API view (apps/api/)
      2. Syslog UDP   → handled by listen_syslog() below (for Celery task use)
    """

    CRITICAL_SIGNATURES = [
        'ET SCAN', 'ET EXPLOIT', 'ET TROJAN', 'ET MALWARE',
        'SHELLCODE', 'SQL Injection', 'XSS', 'BEACON',
    ]

    def process_alert(self, alert: dict) -> dict:
        """
        Processes a normalised IDS alert dict and decides action.

        Expected keys:
          src_ip, dst_ip, signature, severity (1=high … 3=low), timestamp
        """
        src_ip    = alert.get('src_ip', '')
        signature = alert.get('signature', '')
        severity  = int(alert.get('severity', 3))

        # Map alert IP → Device
        device = Device.objects.filter(ip_address=src_ip).first()

        result = {
            'device_found': bool(device),
            'mac':          device.mac_address if device else None,
            'action':       'log',
        }

        if device:
            is_critical = severity == 1 or any(
                kw.lower() in signature.lower()
                for kw in self.CRITICAL_SIGNATURES
            )

            if is_critical:
                device.status = 'quarantined'
                device.save()
                result['action'] = 'quarantine'
                Log.objects.create(
                    device=device,
                    action_taken='IDS_QUARANTINE',
                    message=f"Auto-quarantined via IDS alert: {signature} (severity={severity})"
                )
                logger.warning(f"[IDS] Auto-quarantined {src_ip} ({device.mac_address}): {signature}")
            else:
                Log.objects.create(
                    device=device,
                    action_taken='IDS_ALERT',
                    message=f"IDS alert logged: {signature} (severity={severity})"
                )

        return result

    @staticmethod
    def listen_syslog(host='0.0.0.0', port=5140, timeout=None):
        """
        Lightweight UDP syslog listener. Designed to be run inside a Celery task
        or management command. Parses JSON-formatted Suricata EVE logs.
        """
        handler = IDSAlertHandler()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
        if timeout:
            sock.settimeout(timeout)

        logger.info(f"[IDS] Syslog listener started on UDP {host}:{port}")

        while True:
            try:
                data, addr = sock.recvfrom(65535)
                raw = data.decode('utf-8', errors='replace')

                # Try JSON (Suricata EVE format)
                try:
                    payload = json.loads(raw)
                    alert = {
                        'src_ip':    payload.get('src_ip', ''),
                        'dst_ip':    payload.get('dest_ip', ''),
                        'signature': payload.get('alert', {}).get('signature', ''),
                        'severity':  payload.get('alert', {}).get('severity', 3),
                        'timestamp': payload.get('timestamp', str(datetime.datetime.utcnow())),
                    }
                    handler.process_alert(alert)
                except json.JSONDecodeError:
                    # Plain syslog line — log it raw
                    logger.debug(f"[IDS] Raw syslog from {addr}: {raw[:200]}")

            except socket.timeout:
                break
            except Exception as e:
                logger.error(f"[IDS] Syslog listener error: {e}")
