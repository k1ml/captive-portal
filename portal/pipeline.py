"""Extra steps for the social login pipeline."""

from social_core.exceptions import AuthException

# Both the FreeRADIUS username column and an X.509 common name are limited to 64 characters:
MAX_EMAIL_LENGTH = 64


def check_email(backend, details, response, *args, **kwargs):
    """Insist on a verified email address that we can use as a RADIUS username."""
    email = details.get("email")
    if not email or response.get("email_verified") is not True:
        raise AuthException(backend, "Your login provider has not verified your email address.")
    if len(email) > MAX_EMAIL_LENGTH or not email.isascii():
        raise AuthException(backend, "Your email address is too long, or contains unsupported characters.")
