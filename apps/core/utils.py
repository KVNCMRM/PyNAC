import yaml
from apps.core.models import Switch, Credential
import logging

logger = logging.getLogger(__name__)

class YAMLHandler:
    @staticmethod
    def import_switches(file_path):
        """
        Imports switches and their credentials from a YAML file.
        Example YAML format:
        - name: Switch1
          ip_address: 192.168.1.1
          vendor: cisco_ios
          credentials:
            name: RootCreds
            username: admin
            password: password123
        """
        try:
            with open(file_path, 'r') as file:
                data = yaml.safe_load(file)
                
            count = 0
            for item in data:
                cred_data = item.get('credentials')
                cred, _ = Credential.objects.get_or_create(
                    name=cred_data['name'],
                    defaults={
                        'username': cred_data.get('username', ''),
                        'password': cred_data.get('password', ''),
                        'domain': cred_data.get('domain', ''),
                    }
                )
                
                switch, created = Switch.objects.update_or_create(
                    ip_address=item['ip_address'],
                    defaults={
                        'name': item['name'],
                        'vendor': item.get('vendor', 'generic'),
                        'credentials': cred,
                        'is_active': True
                    }
                )
                if created:
                    count += 1
            return count
        except Exception as e:
            logger.error(f"Failed to import YAML switches: {e}")
            return 0

    @staticmethod
    def export_devices(devices, output_path):
        """
        Exports a queryset of devices to a YAML file.
        """
        data = []
        for device in devices:
            data.append({
                'mac_address': device.mac_address,
                'ip_address': device.ip_address,
                'hostname': device.hostname,
                'os_type': device.os_type,
                'status': device.status,
                'compliance': device.compliance_status,
                'switch': str(device.switch),
                'port': device.port
            })
        
        with open(output_path, 'w') as file:
            yaml.dump(data, file, default_flow_style=False)
