from django.contrib import admin
from django.urls import path, include
from django.db.models import Count
from django.shortcuts import render

# ── Customise the default admin site ──────────────────────────────────────
admin.site.site_header = "PyNAC — Network Access Control"
admin.site.site_title  = "PyNAC Admin"
admin.site.index_title = "Control Panel"


def custom_admin_index(request, extra_context=None):
    from apps.core.models import Device, Switch, Log
    
    context = extra_context or {}
    context.update({
        'title': 'PyNAC Dashboard',
        'device_total':        Device.objects.count(),
        'device_authorized':   Device.objects.filter(status='authorized').count(),
        'device_unauthorized': Device.objects.filter(status='unauthorized').count(),
        'device_quarantined':  Device.objects.filter(status='quarantined').count(),
        'os_stats':            list(Device.objects.values('os_type').annotate(count=Count('id')).order_by('-count')),
        'total_switches':      Switch.objects.count(),
        'active_switches':     Switch.objects.filter(is_active=True).count(),
        'recent_logs':         Log.objects.select_related('device', 'switch').order_by('-timestamp')[:20],
    })
    return original_admin_index(request, extra_context=context)

original_admin_index = admin.site.index
admin.site.index = custom_admin_index


from django.shortcuts import redirect

urlpatterns = [
    path('',       lambda r: redirect('admin:index')),
    path('i18n/', include('django.conf.urls.i18n')),
    path('admin/', admin.site.urls),
    path('api/',   include('apps.api.urls')),
]
