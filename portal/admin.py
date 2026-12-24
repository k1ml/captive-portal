"""Admin configuration for the Portal app."""

from django import forms
from django.conf import settings
from django.contrib import admin, messages
from django.contrib.admin.widgets import AdminTextareaWidget
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.forms import UserChangeForm
from django.contrib.auth.models import User
from django.db import transaction

from portal import radius
from portal.models import IssuedCertificate, Nas, PortalUser

PASSWORD_HELP_TEXT = (
    "Raw passwords are not stored, so there is no way to see the user’s password. This password is only used for "
    "admins (staff) to login to this Django Admin system. It does not change their password to login to the network "
    "(RADIUS) or network devices, which is stored separately in the FreeRADIUS database (as an NT-Password attribute). "
    "To reset that, they should login using Google and generate a new password for themselves."
)


class PortalUserChangeForm(UserChangeForm):
    """Adds settings that are stored in the FreeRADIUS database, or in PortalUser."""

    wifi_disabled = PortalUser._meta.get_field("wifi_disabled").formfield()
    wifi_disabled_message = PortalUser._meta.get_field("wifi_disabled_message").formfield(
        widget=AdminTextareaWidget,
    )
    login_enabled = forms.BooleanField(
        required=False,
        help_text="Allow this user to log in to network devices (RADIUS requests with Service-Type = Login-User). "
        "This doesn't affect logging in to this site, or network access (802.1x).",
    )
    mikrotik_group = forms.ChoiceField(
        required=False,
        label="MikroTik group",
        help_text="The user's group (permissions) when they log in to MikroTik devices. Leave it blank to remove the "
        "Mikrotik-Group attribute.",
    )

    def __init__(self, *args, **kwargs):
        """Show the current state from the FreeRADIUS database and PortalUser."""
        super().__init__(*args, **kwargs)
        # Set this here because UserChangeForm replaces it if the user has no password, as most of ours don't:
        if "password" in self.fields:  # it's not there for staff who can only view users
            self.fields["password"].help_text = PASSWORD_HELP_TEXT
        portal_user = PortalUser.objects.filter(user=self.instance.pk).first()
        if portal_user:
            self.initial["wifi_disabled"] = portal_user.wifi_disabled
            self.initial["wifi_disabled_message"] = portal_user.wifi_disabled_message
        group = ""
        if self.instance.email:
            username = radius.radius_username(self.instance)
            # If there's no row (None) then nothing prevents them from logging in:
            self.initial["login_enabled"] = radius.is_login_enabled(username) is not False
            group = self.initial["mikrotik_group"] = radius.get_mikrotik_group(username)
        if "mikrotik_group" in self.fields:
            # Include the current value even if it's not configured, so that saving the form doesn't change it:
            groups = dict.fromkeys([*settings.MIKROTIK_GROUPS, *([group] if group else [])])
            self.fields["mikrotik_group"].choices = [("", "---------"), *((name, name) for name in groups)]


admin.site.unregister(User)


@admin.register(User)
class PortalUserAccountAdmin(UserAdmin):
    """The standard user admin, plus our own settings for each user."""

    form = PortalUserChangeForm
    fieldsets = (
        *UserAdmin.fieldsets,
        ("Wi-Fi access", {"fields": ["wifi_disabled", "wifi_disabled_message"]}),
        ("Network device access", {"fields": ["login_enabled", "mikrotik_group"]}),
    )

    def save_model(self, request, obj, form, change):
        """Save the user, and update PortalUser and the FreeRADIUS database if necessary."""
        super().save_model(request, obj, form, change)
        if "wifi_disabled" in form.cleaned_data:
            names = ["wifi_disabled", "wifi_disabled_message"]
            values = {name: form.cleaned_data[name] for name in names}
            if any(values.values()):
                PortalUser.objects.update_or_create(user=obj, defaults=values)  # a signal deletes the password
            else:  # don't create a row just to store the defaults
                PortalUser.objects.filter(user=obj).update(**values)
        if "login_enabled" in form.cleaned_data and obj.email:  # these aren't on the form for adding a user
            username = radius.radius_username(obj)
            enabled = form.cleaned_data["login_enabled"]
            if radius.is_login_enabled(username) != enabled:  # including if there's no row yet
                radius.set_login_enabled(username, enabled)
            group = form.cleaned_data["mikrotik_group"]
            if radius.get_mikrotik_group(username) != group:
                radius.set_mikrotik_group(username, group)


@admin.register(PortalUser)
class PortalUserAdmin(admin.ModelAdmin):
    """Shows who has accepted the terms and conditions, and whose Wi-Fi access is disabled."""

    list_display = ["user", "version_accepted", "datetime_accepted", "wifi_disabled"]
    list_filter = ["wifi_disabled"]


@admin.register(IssuedCertificate)
class IssuedCertificateAdmin(admin.ModelAdmin):
    """Shows the certificates that have been issued (read-only)."""

    list_display = ["common_name", "serial_number", "datetime_issued", "datetime_expires"]
    search_fields = ["common_name", "serial_number"]

    def has_add_permission(self, request):
        """Certificates can only be issued by the portal."""
        return False

    def has_change_permission(self, request, obj=None):
        """Certificates can't be changed."""
        return False

    def has_delete_permission(self, request, obj=None):
        """Records of certificates must be kept, in case they need to be revoked."""
        return False


class NasForm(forms.ModelForm):
    """Never shows the current shared secret, so that it can't be read from the page."""

    secret = forms.CharField(
        label="Shared secret",
        max_length=Nas._meta.get_field("secret").max_length,
        widget=forms.PasswordInput(attrs={"autocomplete": "new-password", "class": "vTextField"}),
        help_text="Must be the same as on the device.",
    )

    def __init__(self, *args, **kwargs):
        """Make the secret optional if there already is one."""
        super().__init__(*args, **kwargs)
        self.current_secret = self.instance.secret
        if self.current_secret and "secret" in self.fields:  # it's not there for staff who can only view
            self.initial["secret"] = ""
            self.fields["secret"].required = False
            self.fields["secret"].help_text += " The current one is not shown. Leave it blank to keep it."

    def clean_secret(self):
        """Keep the current secret if a new one wasn't entered."""
        return self.cleaned_data["secret"] or self.current_secret


@admin.register(Nas)
class NasAdmin(admin.ModelAdmin):
    """Manages the devices that may use the RADIUS server, in the FreeRADIUS database."""

    form = NasForm
    list_display = ["shortname", "nasname", "type", "server", "description"]
    search_fields = ["shortname", "nasname", "description"]
    ordering = ["shortname"]

    def get_fieldsets(self, request, obj=None):
        """Explain when changes take effect, and hide the credentials from staff who can only view."""
        fields = ["nasname", "shortname", "description", "secret", "type", "server", "ports", "community"]
        if obj and not self.has_change_permission(request, obj):
            fields = [name for name in fields if name not in {"secret", "community"}]
        if settings.RADIUS_RESTART_COMMAND:
            description = "FreeRADIUS only reads these when it starts, so saving changes restarts it."
        else:
            description = "FreeRADIUS only reads these when it starts, so restart it after making changes."
        return [(None, {"fields": fields, "description": description})]

    def save_model(self, request, obj, form, change):
        """Save the device, and restart FreeRADIUS if anything changed."""
        super().save_model(request, obj, form, change)
        if form.changed_data:
            self.restart_radius(request)

    def delete_model(self, request, obj):
        """Delete the device, and restart FreeRADIUS."""
        super().delete_model(request, obj)
        self.restart_radius(request)

    def delete_queryset(self, request, queryset):
        """Delete several devices, and restart FreeRADIUS once."""
        super().delete_queryset(request, queryset)
        self.restart_radius(request)

    def restart_radius(self, request):
        """Restart FreeRADIUS if configured, once the changes are committed so that it can see them."""

        def restart():
            if radius.restart_server():
                messages.success(request, "FreeRADIUS was told to restart.")
            else:
                messages.error(
                    request,
                    "Your changes were saved, but the command to restart FreeRADIUS failed, so they might not have "
                    "taken effect. See the portal's log for details.",
                )

        if settings.RADIUS_RESTART_COMMAND:
            transaction.on_commit(restart, using="radius")
