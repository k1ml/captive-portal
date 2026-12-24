"""Manage users' Wi-Fi passwords in the FreeRADIUS SQL database."""

import logging
import secrets
import shlex
import subprocess

from Crypto.Hash import MD4
from django.conf import settings
from django.db import transaction
from django.utils.crypto import constant_time_compare

from portal.models import RadCheck, RadReply

# Only lower case, to be easy to type on a phone, and without l, o and i which are easily misread. 20 of these letters
# give 90 bits of entropy. NT hashes are unsalted and very fast to attack, so only the password's randomness protects
# it, which is why users can't choose their own.
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyz"
PASSWORD_LENGTH = 20

# The radcheck row that controls whether a user can log in to network devices, depending on its operator:
LOGIN_CHECK = {"attribute": "Service-Type", "value": "Login-User"}
LOGIN_ENABLED_OP = ":="
LOGIN_DISABLED_OP = "!="

# The radreply attribute that chooses a user's group (i.e. permissions) when they log in to a MikroTik device:
MIKROTIK_GROUP = "Mikrotik-Group"

# How many seconds to wait for the restart command. Must be less than gunicorn's worker timeout, which is 30 by default:
RESTART_TIMEOUT = 20

logger = logging.getLogger(__name__)


def generate_password():
    """Generate a random password."""
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(PASSWORD_LENGTH))


def nt_hash(password):
    """Hash a password as FreeRADIUS expects to find it in NT-Password: the hex MD4 digest of the UTF-16LE password."""
    return MD4.new(password.encode("utf-16-le")).hexdigest().upper()


def radius_username(user):
    """Return the username that a Django user must use for 802.1X."""
    return user.email.lower()


def has_password(username):
    """Check whether a user has a Wi-Fi password."""
    return RadCheck.objects.filter(username=username, attribute="NT-Password").exists()


def check_password(username, password):
    """Check a password against the one in the FreeRADIUS database."""
    row = RadCheck.objects.filter(username=username, attribute="NT-Password").order_by("-id").first()
    return row is not None and constant_time_compare(row.value.upper(), nt_hash(password))


def set_password(username, password):
    """Replace a user's Wi-Fi password, including any that were stored in another format (e.g. Cleartext-Password)."""
    with transaction.atomic(using="radius"):
        delete_password(username)
        RadCheck.objects.create(username=username, attribute="NT-Password", op=":=", value=nt_hash(password))


def delete_password(username):
    """Delete a user's Wi-Fi password, including any that were stored in another format (e.g. Cleartext-Password)."""
    RadCheck.objects.filter(username__iexact=username, attribute__endswith="-Password").delete()


def is_login_enabled(username):
    """
    Check whether a user may log in to network devices, i.e. make requests with Service-Type = Login-User.

    Returns None if there is no Service-Type check for this user, in which case FreeRADIUS doesn't restrict them.
    """
    row = RadCheck.objects.filter(username__iexact=username, **LOGIN_CHECK).order_by("-id").first()
    return None if row is None else row.op == LOGIN_ENABLED_OP


def set_login_enabled(username, enabled):
    """
    Allow or forbid a user to log in to network devices.

    The != operator is a condition: unless the request has a different Service-Type, FreeRADIUS ignores all of the
    user's radcheck rows, including their password. The := operator is an assignment, so it always matches.
    """
    op = LOGIN_ENABLED_OP if enabled else LOGIN_DISABLED_OP
    with transaction.atomic(using="radius"):
        if not RadCheck.objects.filter(username__iexact=username, **LOGIN_CHECK).update(op=op):
            RadCheck.objects.create(username=username, op=op, **LOGIN_CHECK)


def get_mikrotik_group(username):
    """Return the user's group on MikroTik devices, or an empty string if they don't have one."""
    row = RadReply.objects.filter(username__iexact=username, attribute=MIKROTIK_GROUP).order_by("-id").first()
    return "" if row is None else row.value


def set_mikrotik_group(username, group):
    """Replace the user's group on MikroTik devices, or delete it if the new one is empty."""
    with transaction.atomic(using="radius"):
        RadReply.objects.filter(username__iexact=username, attribute=MIKROTIK_GROUP).delete()
        if group:
            RadReply.objects.create(username=username, attribute=MIKROTIK_GROUP, op=":=", value=group)


def restart_server():
    """Run the configured command to restart FreeRADIUS. Returns whether it succeeded, and logs the reason if not."""
    try:
        result = subprocess.run(
            shlex.split(settings.RADIUS_RESTART_COMMAND),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=RESTART_TIMEOUT,
            check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:  # ValueError if the quotes don't match
        logger.error("Failed to run RADIUS_RESTART_COMMAND: %s", exc)
        return False
    if result.returncode:
        logger.error("RADIUS_RESTART_COMMAND failed with status %s: %s", result.returncode, result.stdout.strip())
    return result.returncode == 0
