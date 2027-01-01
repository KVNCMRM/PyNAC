from django.db import models
from django.utils.translation import gettext_lazy as _

class Credential(models.Model):
    name = models.CharField(_("Name"), max_length=100)
    username = models.CharField(_("Username"), max_length=100, blank=True)
    password = models.CharField(_("Password"), max_length=255, blank=True)
    domain = models.CharField(_("Domain"), max_length=100, blank=True, help_text=_("For WMI/Active Directory"))
    secret = models.CharField(_("Secret / Enable Password"), max_length=255, blank=True)
    snmp_community = models.CharField(_("SNMP Community"), max_length=100, blank=True)
    
    class Meta:
        verbose_name = _("Credential")
        verbose_name_plural = _("Credentials")

    def __str__(self):
        return self.name

class Switch(models.Model):
    VENDOR_CHOICES = [
        ('cisco_ios', 'Cisco IOS'),
        ('hp_procurve', 'HP ProCurve'),
        ('huawei', 'Huawei'),
        ('ubiquiti', 'Ubiquiti EdgeSwitch'),
        ('ruijie', 'Ruijie Networks'),
        ('generic', 'Generic SNMP'),
    ]
    
    name = models.CharField(_("Name"), max_length=100)
    ip_address = models.GenericIPAddressField(_("IP Address"), unique=True)
    vendor = models.CharField(_("Vendor"), max_length=50, choices=VENDOR_CHOICES, default='generic')
    credentials = models.ForeignKey(Credential, on_delete=models.PROTECT, verbose_name=_("Credentials"))
    is_active = models.BooleanField(_("Is Active"), default=True)
    last_scan = models.DateTimeField(_("Last Scan"), null=True, blank=True)

    class Meta:
        verbose_name = _("Switch")
        verbose_name_plural = _("Switches")

    def __str__(self):
        return f"{self.name} ({self.ip_address})"

class Device(models.Model):
    STATUS_CHOICES = [
        ('authorized', _('Authorized')),
        ('unauthorized', _('Unauthorized')),
        ('quarantined', _('Quarantined')),
    ]
    
    OS_CHOICES = [
        ('windows', 'Windows'),
        ('linux', 'Linux'),
        ('mac', 'macOS'),
        ('network', 'Network Device'),
        ('unknown', 'Unknown'),
    ]
    
    mac_address = models.CharField(_("MAC Address"), max_length=17, unique=True)
    ip_address = models.GenericIPAddressField(_("IP Address"), null=True, blank=True)
    hostname = models.CharField(_("Hostname"), max_length=255, blank=True)
    vendor = models.CharField(_("Vendor"), max_length=100, blank=True)
    os_type = models.CharField(_("OS Type"), max_length=20, choices=OS_CHOICES, default='unknown')
    status = models.CharField(_("Status"), max_length=20, choices=STATUS_CHOICES, default='unauthorized')
    compliance_status = models.BooleanField(_("Compliance Status"), default=False)
    last_seen = models.DateTimeField(_("Last Seen"), auto_now=True)
    switch = models.ForeignKey(Switch, on_delete=models.SET_NULL, null=True, blank=True, verbose_name=_("Connected Switch"))
    port = models.CharField(_("Port"), max_length=50, blank=True)

    class Meta:
        verbose_name = _("Device")
        verbose_name_plural = _("Devices")

    def __str__(self):
        return f"{self.mac_address} - {self.status}"

class Log(models.Model):
    timestamp = models.DateTimeField(auto_now_add=True)
    device = models.ForeignKey(Device, on_delete=models.CASCADE, null=True, blank=True, verbose_name=_("Device"))
    switch = models.ForeignKey(Switch, on_delete=models.SET_NULL, null=True, blank=True, verbose_name=_("Switch"))
    action_taken = models.CharField(_("Action Taken"), max_length=255)
    message = models.TextField(_("Message"))

    class Meta:
        verbose_name = _("System Log")
        verbose_name_plural = _("System Logs")
        ordering = ['-timestamp']

    def __str__(self):
        return f"{self.timestamp} - {self.action_taken}"
