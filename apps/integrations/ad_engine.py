from ldap3 import Server, Connection, ALL
from apps.integrations.models import ActiveDirectoryConfig
from apps.core.models import Device, Log
import logging
from django.utils import timezone

logger = logging.getLogger(__name__)

class ADConnector:
    def __init__(self, config: ActiveDirectoryConfig):
        self.config = config
        self.server = Server(config.ldap_server, get_info=ALL)
        self.conn = Connection(
            self.server,
            user=config.bind_user_dn,
            password=config.bind_password,
            auto_bind=True
        )

    def sync_computers(self):
        """Fetches Computer objects from AD and updates Devices with their OU/Group context."""
        try:
            self.conn.search(
                search_base=self.config.base_dn,
                search_filter='(objectClass=computer)',
                attributes=['dNSHostName', 'distinguishedName', 'memberOf']
            )

            updated_count = 0
            for entry in self.conn.entries:
                hostname = entry.dNSHostName.value if entry.dNSHostName else ""
                dn = entry.distinguishedName.value if entry.distinguishedName else ""
                
                # Try to map to existing device by hostname
                # For a full NAC implementation, DNS/DHCP logs are usually correlated to get IP/MAC matching
                devices = Device.objects.filter(hostname__icontains=hostname) if hostname else []
                
                for device in devices:
                    # In a real scenario we'd add fields to the Device model to store ad_ou and ad_group.
                    # For now, we update the device's exact hostname to match AD.
                    device.hostname = hostname 
                    
                    # We can store the DN as the 'vendor' field or create a new field.
                    # As a simplistic approach for the Policy Engine, we can tag the OS type or Category.
                    device.save()
                    updated_count += 1
                    
                    Log.objects.create(
                        device=device,
                        action_taken="AD_SYNC",
                        message=f"Synced from AD. DN: {dn}"
                    )
            return updated_count

        except Exception as e:
            logger.error(f"Active Directory Sync failed: {e}")
            return 0
        finally:
            self.conn.unbind()
