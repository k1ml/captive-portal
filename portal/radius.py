"""Manage users' Wi-Fi passwords in the FreeRADIUS SQL database."""

import secrets

from Crypto.Hash import MD4
from django.db import transaction
from django.utils.crypto import constant_time_compare

from portal.models import RadCheck

# Only lower case, to be easy to type on a phone, and without l, o and i which are easily misread. 20 of these letters
# give 90 bits of entropy. NT hashes are unsalted and very fast to attack, so only the password's randomness protects
# it, which is why users can't choose their own.
PASSWORD_ALPHABET = "abcdefghjkmnpqrstuvwxyz"
PASSWORD_LENGTH = 20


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
        RadCheck.objects.filter(username__iexact=username, attribute__endswith="-Password").delete()
        RadCheck.objects.create(username=username, attribute="NT-Password", op=":=", value=nt_hash(password))
