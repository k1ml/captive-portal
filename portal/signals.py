"""Signal handlers for the Portal app."""

from django.conf import settings
from django.db.models.signals import post_save
from django.dispatch import receiver

from portal import radius
from portal.models import PortalUser


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def disable_login_for_new_user(sender, instance, created, raw, **kwargs):
    """Forbid new users to log in to network devices, until an administrator allows it."""
    if created and not raw and instance.email:
        username = radius.radius_username(instance)
        if radius.is_login_enabled(username) is None:
            radius.set_login_enabled(username, False)


@receiver(post_save, sender=PortalUser)
def delete_disabled_password(sender, instance, raw, **kwargs):
    """Delete the Wi-Fi password of a user whose Wi-Fi access is disabled."""
    if instance.wifi_disabled and not raw and instance.user.email:
        radius.delete_password(radius.radius_username(instance.user))
