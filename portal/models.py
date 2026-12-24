"""Database models for the Portal app."""

import ipaddress
import re

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models

HOSTNAME_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOSTNAME = re.compile(rf"(?![\d.]+\Z)({HOSTNAME_LABEL}\.)*{HOSTNAME_LABEL}")  # but not if it looks like an IPv4 address


def validate_nas_name(value):
    """Check that a value is something that FreeRADIUS accepts as a client's address."""
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        if not HOSTNAME.fullmatch(value):
            raise ValidationError("Enter an IP address, a subnet (e.g. 192.0.2.0/24) or a hostname.") from None


class PortalUser(models.Model):
    """Records which version of the terms and conditions a user has accepted, and whether they may use the Wi-Fi."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="portal_user")
    # These are empty if an administrator disabled the user's access before they accepted the terms:
    datetime_accepted = models.DateTimeField("date/time accepted terms", null=True, blank=True)
    version_accepted = models.IntegerField("version of the terms accepted", null=True, blank=True)
    wifi_disabled = models.BooleanField(
        "Wi-Fi access disabled",
        default=False,
        help_text="Delete this user's Wi-Fi password, and stop them getting a new password or certificate in the "
        "portal. This doesn't revoke certificates that they already have. Clearing it doesn't restore the old "
        "password.",
    )
    wifi_disabled_message = models.TextField(
        "message to user",
        blank=True,
        help_text="Shown to the user in the portal while their access is disabled, to explain why (optional).",
    )

    def __str__(self):
        return str(self.user)


class IssuedCertificate(models.Model):
    """Records the serial number of each certificate, which you need in order to revoke it. No keys are stored."""

    # Keep the record if the user is deleted, as the certificate is still valid:
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    common_name = models.CharField(max_length=64)
    serial_number = models.CharField("serial number (hex)", max_length=40, unique=True)
    datetime_issued = models.DateTimeField("date/time issued", auto_now_add=True)
    datetime_expires = models.DateTimeField("date/time expires")

    def __str__(self):
        return f"{self.common_name} ({self.serial_number})"


class RadCheck(models.Model):
    """A row in the FreeRADIUS radcheck table. FreeRADIUS owns the schema, so this is unmanaged."""

    username = models.CharField(max_length=64)
    attribute = models.CharField(max_length=64)
    op = models.CharField(max_length=2)
    value = models.CharField(max_length=253)

    class Meta:
        managed = False
        db_table = "radcheck"

    def __str__(self):
        return f"{self.username} {self.attribute}"  # not the value, which is secret


class RadReply(models.Model):
    """A row in the FreeRADIUS radreply table: an attribute to send when a user logs in. Also unmanaged."""

    username = models.CharField(max_length=64)
    attribute = models.CharField(max_length=64)
    op = models.CharField(max_length=2)
    value = models.CharField(max_length=253)

    class Meta:
        managed = False
        db_table = "radreply"

    def __str__(self):
        return f"{self.username} {self.attribute}"


class Nas(models.Model):
    """A row in the FreeRADIUS nas table: a device that may send requests to the RADIUS server. Also unmanaged."""

    # The database doesn't enforce uniqueness, but FreeRADIUS ignores duplicates:
    nasname = models.CharField(
        "address",
        max_length=128,
        unique=True,
        validators=[validate_nas_name],
        help_text="The IP address, subnet (e.g. 192.0.2.0/24) or hostname that the device's requests come from.",
    )
    shortname = models.CharField("short name", max_length=32, help_text="Identifies the device in FreeRADIUS's logs.")
    type = models.CharField(
        max_length=30,
        default="other",
        help_text='FreeRADIUS only uses this to check for simultaneous logins. If in doubt, use "other".',
    )
    ports = models.PositiveIntegerField(null=True, blank=True, help_text="Not used by FreeRADIUS itself (optional).")
    secret = models.CharField("shared secret", max_length=60)
    server = models.CharField(
        "virtual server",
        max_length=64,
        null=True,
        blank=True,
        help_text="The FreeRADIUS virtual server that handles this device's requests. Leave it blank for the default.",
    )
    community = models.CharField(
        "SNMP community",
        max_length=50,
        null=True,
        blank=True,
        help_text="Not used by FreeRADIUS itself (optional).",
    )
    description = models.CharField(max_length=200, null=True, blank=True)

    class Meta:
        managed = False
        db_table = "nas"
        verbose_name = "NAS (RADIUS client)"
        verbose_name_plural = "NAS devices (RADIUS clients)"

    def __str__(self):
        return f"{self.shortname} ({self.nasname})"
