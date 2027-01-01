from django.contrib import admin
from django.utils.translation import gettext_lazy as _
from .models import ActiveDirectoryConfig
from .ad_engine import ADConnector
import logging

logger = logging.getLogger(__name__)

@admin.register(ActiveDirectoryConfig)
class ActiveDirectoryConfigAdmin(admin.ModelAdmin):
    list_display = ('domain_name', 'ldap_server', 'is_active')
    actions = ['trigger_ad_sync']

    @admin.action(description=_("Trigger Active Directory Sync"))
    def trigger_ad_sync(self, request, queryset):
        total_synced = 0
        for config in queryset.filter(is_active=True):
            try:
                connector = ADConnector(config)
                count = connector.sync_computers()
                total_synced += count
            except Exception as e:
                logger.error(f"Sync failed for {config.domain_name}: {e}")
                self.message_user(request, _(f"Failed to sync {config.domain_name}."), level='error')
        
        self.message_user(request, _(f"AD Sync complete. Updated {total_synced} device(s)."))
