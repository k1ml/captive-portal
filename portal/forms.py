"""Forms for the Portal app."""

from cryptography.hazmat.primitives.serialization import pkcs12
from django import forms
from django.contrib.auth.forms import AuthenticationForm
from django.core.exceptions import ValidationError

from portal.backends import DJANGO_BACKEND


class LoginForm(AuthenticationForm):
    """Login with an email address and generated password."""

    username = forms.EmailField(
        label="Email address",
        widget=forms.EmailInput(attrs={"autofocus": True, "autocomplete": "username", "class": "form-control"}),
    )
    password = forms.CharField(
        strip=False,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password", "class": "form-control"}),
    )
    error_messages = {
        **AuthenticationForm.error_messages,
        "invalid_login": "That email address and password don't match. If you have forgotten your password, log in "
        "with Google to generate a new one.",
    }

    def confirm_login_allowed(self, user):
        """Refuse to log in with a Django password, which is only for the admin system."""
        super().confirm_login_allowed(user)
        if user.backend == DJANGO_BACKEND:
            raise ValidationError(
                "You can't use your Django Admin password here. Use your Wi-Fi password, or log in with Google.",
                code="django_password",
            )


class PasswordTestForm(forms.Form):
    """Test a Wi-Fi password."""

    password = forms.CharField(
        label="Wi-Fi password",
        strip=False,
        max_length=128,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password", "class": "form-control"}),
    )


class CertificateTestForm(forms.Form):
    """Test a certificate, in the PKCS#12 format that the portal issues them in."""

    MAX_SIZE = 100_000

    bundle = forms.FileField(
        label="Certificate file",
        help_text="The .p12 file that you downloaded from here.",
        widget=forms.FileInput(attrs={"accept": ".p12,.pfx", "class": "form-control"}),
    )
    passphrase = forms.CharField(
        label="Certificate password",
        help_text="The one that you were shown when you downloaded it, not your Wi-Fi password.",
        strip=False,
        max_length=128,
        widget=forms.PasswordInput(attrs={"autocomplete": "off", "class": "form-control"}),
    )

    def clean_bundle(self):
        """Return the contents of the file."""
        bundle = self.cleaned_data["bundle"]
        if bundle.size > self.MAX_SIZE:
            raise ValidationError("This file is too big to be a certificate.")
        return bundle.read()

    def clean(self):
        """Check that the password opens the file."""
        data = super().clean()
        if "bundle" in data and "passphrase" in data:
            try:
                key, cert, _ = pkcs12.load_key_and_certificates(data["bundle"], data["passphrase"].encode())
            except ValueError:
                raise ValidationError("That password doesn't open this file, or it isn't a .p12 file.") from None
            if not key or not cert:
                raise ValidationError("This file doesn't contain both a certificate and its private key.")
            data["certificate"] = cert
        return data
