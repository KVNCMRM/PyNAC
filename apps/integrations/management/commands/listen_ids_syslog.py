from django.core.management.base import BaseCommand
from apps.integrations.ids_handler import IDSAlertHandler
import logging

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = 'Listen for IDS/IPS alerts on a UDP syslog port (Snort / Barnyard2 / Suricata).'

    def add_arguments(self, parser):
        parser.add_argument(
            '--host', type=str, default='0.0.0.0',
            help='Host/IP to bind the UDP listener (default: 0.0.0.0)',
        )
        parser.add_argument(
            '--port', type=int, default=5140,
            help='UDP port to listen on (default: 5140)',
        )

    def handle(self, *args, **options):
        host = options['host']
        port = options['port']

        self.stdout.write(self.style.NOTICE(
            f'[IDS Listener] Starting UDP syslog listener on {host}:{port} ...\n'
            f'  Supports: Suricata EVE JSON, Snort/Barnyard2 syslog\n'
            f'  Press CTRL+C to stop.\n'
        ))

        try:
            IDSAlertHandler.listen_syslog(host=host, port=port)
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING('\n[IDS Listener] Stopped by user.'))
