from django.db import models
from django.utils.translation import gettext_lazy as _

class Policy(models.Model):
    ACTION_CHOICES = [
        ('permit', _('Permit')),
        ('deny', _('Deny')),
        ('isolate', _('Isolate (VLAN)')),
    ]
    
    name = models.CharField(_("Policy Name"), max_length=100)
    priority = models.PositiveIntegerField(_("Priority"), default=100, help_text=_("Lower values have higher priority"))
    action = models.CharField(_("Action"), max_length=20, choices=ACTION_CHOICES, default='permit')
    vlan_id = models.PositiveIntegerField(_("VLAN ID"), null=True, blank=True, help_text=_("VLAN ID for 'Isolate' action"))
    is_active = models.BooleanField(_("Is Active"), default=True)
    description = models.TextField(_("Description"), blank=True)

    class Meta:
        verbose_name = _("Policy")
        verbose_name_plural = _("Policies")
        ordering = ['priority', 'name']

    def __str__(self):
        return f"{self.name} (Priority: {self.priority})"

class PolicyRule(models.Model):
    ATTRIBUTE_CHOICES = [
        ('mac_address', _('MAC Address')),
        ('ip_address', _('IP Address')),
        ('hostname', _('Hostname')),
        ('vendor', _('Vendor')),
        ('category', _('Device Category')),
        ('ad_ou', _('Active Directory OU')),
        ('ad_group', _('Active Directory Group')),
    ]
    
    OPERATOR_CHOICES = [
        ('eq', _('Equals')),
        ('contains', _('Contains')),
        ('regex', _('Regular Expression')),
        ('starts', _('Starts With')),
    ]
    
    policy = models.ForeignKey(Policy, on_delete=models.CASCADE, related_name='rules', verbose_name=_("Policy"))
    attribute = models.CharField(_("Attribute"), max_length=50, choices=ATTRIBUTE_CHOICES)
    operator = models.CharField(_("Operator"), max_length=20, choices=OPERATOR_CHOICES, default='eq')
    value = models.CharField(_("Value"), max_length=255)

    class Meta:
        verbose_name = _("Policy Rule")
        verbose_name_plural = _("Policy Rules")

    def __str__(self):
        return f"{self.attribute} {self.operator} {self.value}"
