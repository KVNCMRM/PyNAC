import logging
from celery import shared_task
from django.utils import timezone

logger = logging.getLogger(__name__)


@shared_task(bind=True, max_retries=3, default_retry_delay=60)
def scan_switch_mac_table(self, switch_id: int):
    """
    Celery task: Scans a single switch's MAC table via NAPALM.
    Triggered on-demand or by the periodic beat schedule.
    """
    from apps.core.models import Switch
    from apps.visibility.engine import VisibilityEngine

    try:
        switch = Switch.objects.get(pk=switch_id, is_active=True)
        engine = VisibilityEngine(switch)
        count  = engine.scan_mac_table()
        logger.info(f"[Celery] Switch {switch.name}: {count} device(s) updated.")
        return {'switch': switch.name, 'devices_updated': count}
    except Switch.DoesNotExist:
        logger.warning(f"[Celery] Switch {switch_id} not found or inactive.")
        return {'error': 'switch_not_found'}
    except Exception as exc:
        logger.error(f"[Celery] Scan failed for switch {switch_id}: {exc}")
        raise self.retry(exc=exc)


@shared_task
def scan_all_active_switches():
    """
    Periodic Celery task: Triggers MAC-table scan on ALL active switches.
    Schedule via Celery Beat (see settings.py CELERY_BEAT_SCHEDULE).
    """
    from apps.core.models import Switch

    switch_ids = list(Switch.objects.filter(is_active=True).values_list('id', flat=True))
    for sid in switch_ids:
        scan_switch_mac_table.delay(sid)

    logger.info(f"[Celery Beat] Queued scans for {len(switch_ids)} active switch(es).")
    return {'queued': len(switch_ids)}


@shared_task
def enforce_ids_quarantine(device_id: int, reason: str):
    """
    Quarantines a device's switch port after an IDS alert.
    Called automatically by IDSAlertHandler for severity-1 alerts.
    """
    from apps.core.models import Device
    from apps.enforcement.engine import EnforcementEngine

    try:
        device = Device.objects.select_related('switch').get(pk=device_id)
        if not device.switch:
            return {'error': 'no_switch'}
        engine = EnforcementEngine(device.switch)
        success = engine.shutdown_port(device)
        return {'device': device.mac_address, 'quarantined': success, 'reason': reason}
    except Device.DoesNotExist:
        return {'error': 'device_not_found'}
