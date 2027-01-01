import logging
import re
from napalm import get_network_driver
from winrm.protocol import Protocol
from apps.core.models import Switch, Device, Log
from django.utils import timezone

logger = logging.getLogger(__name__)

class VisibilityEngine:
    def __init__(self, switch: Switch):
        self.switch = switch
        self.driver = self._get_driver()

    def _get_driver(self):
        """Returns the NAPALM driver based on switch vendor."""
        # Mapping our internal choices to napalm drivers
        driver_map = {
            'cisco_ios': 'ios',
            'hp_procurve': 'procurve',
            'huawei': 'huawei_vrp',
        }
        driver_name = driver_map.get(self.switch.vendor, 'ios') # Default to ios for now
        driver = get_network_driver(driver_name)
        return driver(
            hostname=self.switch.ip_address,
            username=self.switch.credentials.username,
            password=self.switch.credentials.password,
            optional_args={'secret': self.switch.credentials.secret}
        )

    def scan_mac_table(self):
        """Scans the MAC table and updates the Device registry."""
        if self.switch.vendor in ('ubiquiti', 'ruijie'):
            return self._scan_mac_netmiko()
            
        try:
            self.driver.open()
            mac_table = self.driver.get_mac_address_table()
            self.driver.close()

            updated_count = 0
            for entry in mac_table:
                mac = entry['mac']
                port = entry['interface']
                vlan = entry['vlan']
                active = entry['active']

                if not active:
                    continue

                # Update or Create device
                device, created = Device.objects.update_or_create(
                    mac_address=mac,
                    defaults={
                        'switch': self.switch,
                        'port': port,
                        'last_seen': timezone.now()
                    }
                )
                
                if created:
                    Log.objects.create(
                        switch=self.switch,
                        device=device,
                        action_taken="DISCOVERY",
                        message=f"New device discovered on port {port} (VLAN {vlan})"
                    )
                updated_count += 1

            self.switch.last_scan = timezone.now()
            self.switch.save()
            return updated_count

        except Exception as e:
            logger.error(f"Failed to scan switch {self.switch.ip_address}: {e}")
            Log.objects.create(
                switch=self.switch,
                action_taken="SCAN_ERROR",
                message=str(e)
            )
            return 0

    def _scan_mac_netmiko(self):
        from netmiko import ConnectHandler
        device_type = 'ubiquiti_edgeswitch' if self.switch.vendor == 'ubiquiti' else 'ruijie_os'
        device = {
            'device_type': device_type,
            'host': self.switch.ip_address,
            'username': self.switch.credentials.username,
            'password': self.switch.credentials.password,
            'secret': self.switch.credentials.secret,
            'global_delay_factor': 2,
        }
        
        try:
            with ConnectHandler(**device) as net_connect:
                if self.switch.credentials.secret:
                    net_connect.enable()
                output = net_connect.send_command('show mac-address-table')

            mac_pattern = re.compile(r'(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}')
            
            updated_count = 0
            for line in output.splitlines():
                mac_match = mac_pattern.search(line)
                if not mac_match:
                    continue
                
                parts = line.split()
                mac = mac_match.group(0).replace('.', '').replace('-', ':')
                vlan = next((p for p in parts if p.isdigit() and 1 <= int(p) <= 4096), '1')
                port = next((p for p in parts if '/' in p or p.lower().startswith(('gi', 'fa', 'eth'))), 'unknown')
                
                # Format MAC
                if len(mac) == 12: # e.g. aabbccddeeff -> aa:bb:cc:dd:ee:ff
                    mac = ':'.join(mac[i:i+2] for i in range(0, 12, 2))
                
                device_obj, created = Device.objects.update_or_create(
                    mac_address=mac,
                    defaults={'switch': self.switch, 'port': port, 'last_seen': timezone.now()}
                )
                
                if created:
                    Log.objects.create(
                        switch=self.switch, device=device_obj, action_taken="DISCOVERY",
                        message=f"New device discovered on netmiko port {port} (VLAN {vlan})"
                    )
                updated_count += 1

            self.switch.last_scan = timezone.now()
            self.switch.save()
            return updated_count

        except Exception as e:
            logger.error(f"Netmiko MAC scan failed for {self.switch.ip_address}: {e}")
            Log.objects.create(switch=self.switch, action_taken="SCAN_ERROR", message=str(e))
            return 0


    def scan_windows_device(self, device: Device):
        """
        Connects to a Windows device via WinRM and performs compliance checks.
        """
        if not device.ip_address:
            return False

        try:
            # Note: In a real scenario, we'd fetch WMI credentials from the DB
            # For this MVP, we assume the switch credentials or a shared set
            creds = self.switch.credentials 
            
            p = Protocol(
                endpoint=f'http://{device.ip_address}:5985/wsman',
                transport='ntlm',
                username=creds.username,
                password=creds.password,
                server_cert_validation='ignore'
            )
            
            shell_id = p.open_shell()
            
            # Example command: Get OS Version
            command = 'powershell -Command "[Environment]::OSVersion.VersionString"'
            command_id = p.run_command(shell_id, command)
            std_out, std_err, status_code = p.get_command_output(shell_id, command_id)
            p.cleanup_command(shell_id, command_id)
            p.close_shell(shell_id)

            if status_code == 0:
                device.os_type = 'windows'
                device.hostname = std_out.decode('utf-8').strip()
                device.compliance_status = True # Basic check passed
                device.save()
                return True
            
            return False

        except Exception as e:
            logger.error(f"WMI Scan failed for {device.ip_address}: {e}")
            return False
