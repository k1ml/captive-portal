"""
A Django Admin site that doesn't accept Wi-Fi passwords.

They're saved on users' devices and stored as weak hashes, so they shouldn't give anyone access to the admin system.
"""

from django.contrib.admin import AdminSite
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth import BACKEND_SESSION_KEY
from django.core.exceptions import ValidationError

from portal.backends import RADIUS_BACKEND


class PortalAdminLoginForm(AdminAuthenticationForm):
    """Refuses to log in with a Wi-Fi password."""

    def confirm_login_allowed(self, user):
        """Check which kind of password the user entered."""
        super().confirm_login_allowed(user)
        if user.backend == RADIUS_BACKEND:
            raise ValidationError(
                "You can't use your Wi-Fi password here. Use your Django Admin password, or log in with Google.",
                code="wifi_password",
            )


class PortalAdminSite(AdminSite):
    """Requires users to have logged in with Google or their Django password."""

    login_form = PortalAdminLoginForm
    login_template = "portal/admin_login.html"
    site_url = None  # Hide "View site", because our base_site.html has a "Return to portal" link instead

    def has_permission(self, request):
        """Refuse sessions that were started on the portal's own login page with a Wi-Fi password."""
        return super().has_permission(request) and request.session.get(BACKEND_SESSION_KEY) != RADIUS_BACKEND
