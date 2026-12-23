"""Application configuration for the Django Admin system."""

from django.contrib.admin.apps import AdminConfig


class PortalAdminConfig(AdminConfig):
    """Use our own admin site, which doesn't accept Wi-Fi passwords."""

    default_site = "portal.admin_site.PortalAdminSite"
