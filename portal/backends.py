"""Authentication backends for the Portal app."""

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend

from portal.radius import check_password

# How users can log in with a password, as recorded in their session. Wi-Fi passwords are only for the portal, and
# Django passwords are only for the admin system. Google works for both.
RADIUS_BACKEND = "portal.backends.RadiusBackend"
DJANGO_BACKEND = "django.contrib.auth.backends.ModelBackend"


class RadiusBackend(ModelBackend):
    """Logs users in with their email address and Wi-Fi password, as stored in the FreeRADIUS database."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        """Return the user if their credentials are valid, otherwise None."""
        if not username or not password or not check_password(username.lower(), password):
            return None
        try:
            user = get_user_model().objects.get(email__iexact=username)
        except (get_user_model().DoesNotExist, get_user_model().MultipleObjectsReturned):
            return None
        return user if self.user_can_authenticate(user) else None
