from django.db import models
from django.utils.translation import gettext_lazy as _

class ActiveDirectoryConfig(models.Model):
    domain_name = models.CharField(_("Domain Name"), max_length=150, help_text=_("e.g., corp.local"))
    ldap_server = models.CharField(_("LDAP Server URL"), max_length=255, help_text=_("e.g., ldap://dc1.corp.local:389 or ldaps://dc1...:636"))
    base_dn = models.CharField(_("Base DN"), max_length=255, help_text=_("e.g., DC=corp,DC=local"))
    bind_user_dn = models.CharField(_("Bind User DN"), max_length=255, help_text=_("e.g., CN=ServiceAccount,OU=Services,DC=corp,DC=local"))
    bind_password = models.CharField(_("Bind Password"), max_length=255)
    is_active = models.BooleanField(_("Is Active"), default=True)

    class Meta:
        verbose_name = _("Active Directory Config")
        verbose_name_plural = _("Active Directory Configs")

    def __str__(self):
        return f"{self.domain_name} ({self.ldap_server})"
