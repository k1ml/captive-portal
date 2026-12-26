"""Template context processors for the Portal app."""

from django.conf import settings

from portal import eapol


def wifi(request):
    """Make the Wi-Fi network's name, and the settings for the navbar, available to all templates."""
    return {
        "WIFI_NETWORK_NAME": settings.WIFI_NETWORK_NAME,
        "WEBSITE_URL": settings.WEBSITE_URL,
        "LOGO_FILE": settings.LOGO_FILE,
        "TEST_PAGE_ENABLED": eapol.is_configured(),
    }
