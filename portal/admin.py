"""Admin configuration for the Portal app."""

from django.contrib import admin

from portal.models import IssuedCertificate, PortalUser


@admin.register(PortalUser)
class PortalUserAdmin(admin.ModelAdmin):
    """Shows who has accepted the terms and conditions."""

    list_display = ["user", "version_accepted", "datetime_accepted"]


@admin.register(IssuedCertificate)
class IssuedCertificateAdmin(admin.ModelAdmin):
    """Shows the certificates that have been issued (read-only)."""

    list_display = ["common_name", "serial_number", "datetime_issued", "datetime_expires"]
    search_fields = ["common_name", "serial_number"]

    def has_add_permission(self, request):
        """Certificates can only be issued by the portal."""
        return False

    def has_change_permission(self, request, obj=None):
        """Certificates can't be changed."""
        return False

    def has_delete_permission(self, request, obj=None):
        """Records of certificates must be kept, in case they need to be revoked."""
        return False
