"""Forms for the Portal app."""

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
