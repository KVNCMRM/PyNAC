import logging
from napalm import get_network_driver
from apps.core.models import Switch, Device, Log
from django.utils import timezone

logger = logging.getLogger(__name__)


class EnforcementEngine:
    """
    Applies network enforcement decisions to switches via NAPALM.
    Supports: VLAN assignment, Port shutdown.
    """

    def __init__(self, switch: Switch):
        self.switch = switch

    def _get_connection(self):
        driver_map = {
            'cisco_ios': 'ios',
            'hp_procurve': 'procurve',
            'huawei': 'huawei_vrp',
        }
        driver_name = driver_map.get(self.switch.vendor, 'ios')
        driver = get_network_driver(driver_name)
        return driver(
            hostname=self.switch.ip_address,
            username=self.switch.credentials.username,
            password=self.switch.credentials.password,
            optional_args={'secret': self.switch.credentials.secret}
        )

    def assign_vlan(self, device: Device, vlan_id: int) -> bool:
        """
        Assigns a VLAN to the port a device is connected to.
        """
        if not device.port:
            logger.warning(f"Cannot assign VLAN: device {device.mac_address} has no port info.")
            return False

        try:
            if self.switch.vendor in ('ubiquiti', 'ruijie'):
                self._netmiko_enforce(device.port, 'vlan', vlan_id)
            else:
                conn = self._get_connection()
                conn.open()
                config = self._build_vlan_config(device.port, vlan_id)
                conn.load_merge_candidate(config=config)
                conn.commit_config()
                conn.close()

            # Update device status
            if vlan_id == getattr(self.switch, 'quarantine_vlan', None):
                device.status = 'quarantined'
            else:
                device.status = 'authorized'
            device.save()

            Log.objects.create(
                device=device,
                switch=self.switch,
                action_taken='VLAN_ASSIGN',
                message=f"Port {device.port} assigned to VLAN {vlan_id}"
            )
            return True

        except Exception as e:
            logger.error(f"VLAN assignment failed on {self.switch.ip_address}: {e}")
            Log.objects.create(
                device=device,
                switch=self.switch,
                action_taken='ENFORCE_ERROR',
                message=str(e)
            )
            return False

    def shutdown_port(self, device: Device) -> bool:
        """
        Administratively shuts down the port a device is connected to.
        """
        if not device.port:
            return False
        try:
            if self.switch.vendor in ('ubiquiti', 'ruijie'):
                self._netmiko_enforce(device.port, 'shutdown')
            else:
                conn = self._get_connection()
                conn.open()
                config = self._build_shutdown_config(device.port)
                conn.load_merge_candidate(config=config)
                conn.commit_config()
                conn.close()

            device.status = 'quarantined'
            device.save()

            Log.objects.create(
                device=device,
                switch=self.switch,
                action_taken='PORT_SHUTDOWN',
                message=f"Port {device.port} shut down (Quarantine)"
            )
            return True

        except Exception as e:
            logger.error(f"Port shutdown failed: {e}")
            return False

    def _build_vlan_config(self, port: str, vlan_id: int) -> str:
        """Generates vendor-specific VLAN config."""
        vendor = self.switch.vendor
        if vendor == 'cisco_ios':
            return (
                f"interface {port}\n"
                f" switchport access vlan {vlan_id}\n"
                f" no switchport trunk allowed vlan\n"
            )
        elif vendor == 'hp_procurve':
            return f"vlan {vlan_id}\n untagged {port}\n"
        elif vendor == 'huawei':
            return (
                f"interface {port}\n"
                f" port default vlan {vlan_id}\n"
            )
        return ""

    def _build_shutdown_config(self, port: str) -> str:
        """Generates vendor-specific shutdown config."""
        vendor = self.switch.vendor
        if vendor in ('cisco_ios', 'huawei'):
            return f"interface {port}\n shutdown\n"
        elif vendor == 'hp_procurve':
            return f"interface {port}\n disable\n"
        return ""

    def _netmiko_enforce(self, port: str, action: str, vlan_id: int = None):
        """Fallback enforcer for Netmiko native switches like Ubiquiti & Ruijie."""
        from netmiko import ConnectHandler
        device_type = 'ubiquiti_edgeswitch' if self.switch.vendor == 'ubiquiti' else 'ruijie_os'
        device = {
            'device_type': device_type,
            'host': self.switch.ip_address,
            'username': self.switch.credentials.username,
            'password': self.switch.credentials.password,
            'secret': self.switch.credentials.secret,
        }
        
        commands = [f"interface {port}"]
        
        if action == 'shutdown':
            commands.append("shutdown" if self.switch.vendor == 'ruijie' else "shutdown")
        elif action == 'vlan':
            if self.switch.vendor == 'ubiquiti':
                commands.extend([f"vlan pvid {vlan_id}", f"vlan participation include {vlan_id}"])
            else:
                commands.append(f"switchport access vlan {vlan_id}")
                
        with ConnectHandler(**device) as net_connect:
            if self.switch.credentials.secret:
                net_connect.enable()
            net_connect.send_config_set(commands)

