"""Authentication backends for the Portal app."""

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import ModelBackend

from portal.radius import check_password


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
