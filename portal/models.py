"""Create your models here."""

from datetime import datetime

import attrs
from django.db import models


# Use attrs to define a nice __repr__:
"""@attrs.define(
    these={
        "email_address": attrs.field(validator=attrs.validators.instance_of(str)),
        "mac_address": attrs.field(validator=attrs.validators.instance_of(str)),
        "datetime_first_used": attrs.field(validator=attrs.validators.instance_of(datetime)),
        "datetime_last_used": attrs.field(validator=attrs.validators.instance_of(datetime)),
        "vlan": attrs.field(validator=attrs.validators.instance_of(int)),
    },
    init=False,
)"""


class PortalUser(models.Model):
    """Records a captive portal user authenticated by their email address (OAuth2)."""

    email_address = models.EmailField()
    mac_address = models.CharField(max_length=17)
    datetime_first_used = models.DateTimeField("date/time first used")
    datetime_last_used = models.DateTimeField("date/time last used")
    vlan = models.IntegerField()
