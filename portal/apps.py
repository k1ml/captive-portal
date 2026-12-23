"""Configuration for the Portal app."""

from django.apps import AppConfig


class PortalConfig(AppConfig):
    """Configuration for the Portal app."""

    name = "portal"

    def ready(self):
        """Connect the signal handlers."""
        from portal import signals  # noqa: F401
