"""Template context processors for the Portal app."""

from django.conf import settings


def wifi(request):
    """Make the Wi-Fi network's name available to all templates."""
    return {"WIFI_NETWORK_NAME": settings.WIFI_NETWORK_NAME}
