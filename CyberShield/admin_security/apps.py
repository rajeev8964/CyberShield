from django.apps import AppConfig
from django.contrib.admin.apps import AdminConfig


class AdminSecurityConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "admin_security"


class CyberShieldAdminConfig(AdminConfig):
    default_site = "admin_security.admin_site.CyberShieldAdminSite"
