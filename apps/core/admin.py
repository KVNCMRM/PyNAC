from django.contrib import admin
from django.utils.translation import gettext_lazy as _
from .models import Credential, Switch, Device, Log


@admin.register(Credential)
class CredentialAdmin(admin.ModelAdmin):
    list_display = ('name', 'username', 'domain')
    search_fields = ('name', 'username')


@admin.register(Switch)
class SwitchAdmin(admin.ModelAdmin):
    list_display = ('name', 'ip_address', 'vendor', 'is_active', 'last_scan')
    list_filter = ('vendor', 'is_active')
    search_fields = ('name', 'ip_address')
    actions = ['trigger_scan']

    @admin.action(description=_("Trigger SNMP Scan"))
    def trigger_scan(self, request, queryset):
        from apps.visibility.engine import VisibilityEngine
        import logging
        total_discovered = 0
        for switch in queryset:
            try:
                engine = VisibilityEngine(switch)
                count = engine.scan_mac_table()
                if count:
                    total_discovered += count
            except Exception as e:
                logging.getLogger(__name__).error(f"Scan failed for {switch.ip_address}: {e}")
                self.message_user(request, _(f"Failed to scan {switch.name}: {e}"), level='error')
        
        self.message_user(request, _(f"Scan complete. Discovered/Updated {total_discovered} device entries."))


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ('mac_address', 'ip_address', 'hostname', 'os_type', 'status', 'compliance_status', 'last_seen', 'switch', 'port')
    list_filter = ('status', 'os_type', 'compliance_status', 'switch')
    search_fields = ('mac_address', 'ip_address', 'hostname')
    readonly_fields = ('last_seen',)
    actions = ['trigger_wmi_scan', 'assign_quarantine_vlan', 'assign_auth_vlan']

    def get_urls(self):
        from django.urls import path
        urls = super().get_urls()
        custom_urls = [
            path('manual-wmi-scan/', self.admin_site.admin_view(self.manual_wmi_scan), name='core_device_manual_wmi_scan'),
        ]
        return custom_urls + urls

    def manual_wmi_scan(self, request):
        from django.shortcuts import redirect
        from apps.visibility.engine import VisibilityEngine
        from apps.core.models import Switch, Device
        
        target = request.POST.get('target', '').strip()
        if not target:
            self.message_user(request, _("Please enter an IP or MAC address."), level='warning')
            return redirect('admin:core_device_changelist')

        # Find or Create Device
        device = Device.objects.filter(ip_address=target).first() or \
                 Device.objects.filter(mac_address__iexact=target).first()
        
        if not device:
            # Attempt to create a temporary/new device for scanning if it's an IP
            if '.' in target:
                device = Device.objects.create(ip_address=target, mac_address=f"SCAN-{target}")
            else:
                self.message_user(request, _("Device not found and could not be auto-created."), level='error')
                return redirect('admin:core_device_changelist')

        switch = Switch.objects.filter(is_active=True).first()
        if not switch:
            self.message_user(request, _("No active switch found for credentials."), level='error')
            return redirect('admin:core_device_changelist')

        engine = VisibilityEngine(switch)
        if engine.scan_windows_device(device):
            self.message_user(request, _(f"WMI Scan successful: {device.hostname or target} is compliant."))
        else:
            self.message_user(request, _(f"WMI Scan failed for {target}."), level='error')
            
        return redirect('admin:core_device_changelist')

    @admin.action(description=_("Run WMI Compliance Scan"))
    def trigger_wmi_scan(self, request, queryset):
        from apps.visibility.engine import VisibilityEngine
        from apps.core.models import Switch
        
        switch = Switch.objects.filter(is_active=True).first()
        if not switch:
            self.message_user(request, _("No active switch found to fetch WMI credentials."), level='error')
            return
            
        engine = VisibilityEngine(switch)
        success_count = 0
        for device in queryset.filter(ip_address__isnull=False):
            if engine.scan_windows_device(device):
                success_count += 1
                
        self.message_user(request, _(f"WMI Scan complete. {success_count} device(s) passed compliance check."))

    @admin.action(description=_("Change Port -> Quarantine VLAN (999)"))
    def assign_quarantine_vlan(self, request, queryset):
        from apps.enforcement.engine import EnforcementEngine
        success_count = 0
        for device in queryset:
            if device.switch:
                engine = EnforcementEngine(device.switch)
                if engine.assign_vlan(device, 999):
                    device.status = 'quarantined'
                    device.save()
                    success_count += 1
        self.message_user(request, _(f"{success_count} device(s) moved to Quarantine VLAN."))

    @admin.action(description=_("Change Port -> Authorized VLAN (10)"))
    def assign_auth_vlan(self, request, queryset):
        from apps.enforcement.engine import EnforcementEngine
        success_count = 0
        for device in queryset:
            if device.switch:
                engine = EnforcementEngine(device.switch)
                if engine.assign_vlan(device, 10):
                    device.status = 'authorized'
                    device.save()
                    success_count += 1
        self.message_user(request, _(f"{success_count} device(s) moved to Authorized VLAN."))


from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.models import User
from django.contrib.admin.models import LogEntry
from django.utils.safestring import mark_safe

@admin.register(Log)
class LogAdmin(admin.ModelAdmin):
    list_display = ('timestamp', 'action_taken', 'device', 'switch')
    list_filter = ('action_taken', 'timestamp')
    search_fields = ('message', 'action_taken')
    readonly_fields = ('timestamp', 'device', 'switch', 'action_taken', 'message')

    def has_add_permission(self, request):
        return False

admin.site.unregister(User)

@admin.register(User)
class CustomUserAdmin(BaseUserAdmin):
    """
    Extends standard UserAdmin to include action history in 'Important dates'.
    """
    def get_fieldsets(self, request, obj=None):
        fieldsets = list(super().get_fieldsets(request, obj))
        for name, data in fieldsets:
            if name == _('Important dates'):
                data['fields'] = list(data['fields']) + ['get_action_history']
        return tuple(fieldsets)

    readonly_fields = BaseUserAdmin.readonly_fields + ('get_action_history',)

    def get_action_history(self, obj):
        if not obj.pk:
            return _("No history for new users.")
        
        actions = LogEntry.objects.filter(user=obj).order_by('-action_time')[:10]
        if not actions.exists():
            return _("No actions recorded yet.")

        html = '<ul style="margin:0; padding:0; list-style:none;">'
        for action in actions:
            icon = '✅' if action.is_addition() else '✏️' if action.is_change() else '🗑️'
            html += f'<li style="margin-bottom:5px;">{icon} <b>{action.action_time.strftime("%d/%m %H:%M")}</b>: {action.object_repr} ({action.get_change_message() or action.get_action_flag_display()})</li>'
        html += '</ul>'
        
        from django.urls import reverse
        log_url = reverse('admin:admin_logentry_changelist') + f'?user__id__exact={obj.pk}'
        html += f'<div style="margin-top:10px;"><a href="{log_url}" class="button" style="background:#667eea; color:white; padding:4px 10px; border-radius:4px;">{_("See All Activity")}</a></div>'
        
        return mark_safe(html)

    get_action_history.short_description = _("Recent Action History")
