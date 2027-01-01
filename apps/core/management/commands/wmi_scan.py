from django.core.management.base import BaseCommand, CommandError
from apps.core.models import Device


class Command(BaseCommand):
    help = 'Run a WMI/WinRM compliance scan on Windows devices.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--mac', type=str, default=None,
            help='Scan a specific device by MAC address. Omit to scan all Windows devices.',
        )
        parser.add_argument(
            '--ip', type=str, default=None,
            help='Scan a specific device by IP address.',
        )

    def handle(self, *args, **options):
        mac = options['mac']
        ip  = options['ip']

        if mac:
            devices = Device.objects.filter(mac_address__iexact=mac)
        elif ip:
            devices = Device.objects.filter(ip_address=ip)
        else:
            devices = Device.objects.filter(os_type='windows', ip_address__isnull=False)

        if not devices.exists():
            self.stdout.write(self.style.WARNING('No matching devices found.'))
            return

        from apps.visibility.engine import VisibilityEngine
        from apps.core.models import Switch

        # Use the first active switch as the credential source
        switch = Switch.objects.filter(is_active=True).first()
        if not switch:
            raise CommandError('No active switch found. Cannot retrieve WMI credentials.')

        engine  = VisibilityEngine(switch)
        success = 0
        failed  = 0

        for device in devices:
            self.stdout.write(f'  Scanning {device.ip_address} ({device.mac_address})...')
            result = engine.scan_windows_device(device)
            if result:
                self.stdout.write(self.style.SUCCESS(f'    ✅ {device.hostname} — compliant'))
                success += 1
            else:
                self.stdout.write(self.style.ERROR(f'    ❌ Scan failed'))
                failed += 1

        self.stdout.write(self.style.SUCCESS(
            f'\nDone: {success} succeeded, {failed} failed out of {success + failed} device(s).'
        ))
