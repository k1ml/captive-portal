"""Database models for the Portal app."""

from django.conf import settings
from django.db import models


class PortalUser(models.Model):
    """Records which version of the terms and conditions a user has accepted."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="portal_user")
    datetime_accepted = models.DateTimeField("date/time accepted terms")
    version_accepted = models.IntegerField("version of the terms accepted")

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
