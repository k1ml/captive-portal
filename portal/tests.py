"""Tests for the Portal app."""

import io
import logging
import plistlib
import re
import shlex
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.conf import settings
from django.contrib import admin
from django.contrib.auth.models import Permission, User
from django.contrib.staticfiles import finders
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone
from social_core.backends.google import GoogleOAuth2
from social_core.exceptions import AuthException, AuthForbidden
from social_django.utils import load_strategy

from portal import certificates, eapol, qr, radius
from portal.models import IssuedCertificate, Nas, PortalUser, RadCheck, RadReply

pytestmark = pytest.mark.django_db(databases=["default", "radius"])

EMAIL = "alice@example.com"


@pytest.fixture
def user():
    """Create a user who has accepted the terms."""
    user = User.objects.create_user("alice", "Alice@example.com")
    PortalUser.objects.create(
        user=user,
        datetime_accepted=timezone.now(),
        version_accepted=settings.TERMS_CURRENT_VERSION,
    )
    return user


@pytest.fixture
def user_client(client, user):
    """Log in as the user, as if they had used Google."""
    client.force_login(user, backend="social_core.backends.google.GoogleOAuth2")
    return client


@pytest.fixture(params=["rsa", "ec"])
def ca(request, tmp_path, settings):
    """Configure a CA, and return its certificate."""
    is_rsa = request.param == "rsa"
    key = rsa.generate_private_key(65537, 2048) if is_rsa else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(UTC)
    cert = (
        x509
        .CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "ca.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"secret"),
        ),
    )
    settings.WIFI_CA_CERT_FILE = str(tmp_path / "ca.pem")
    settings.WIFI_CA_KEY_FILE = str(tmp_path / "ca.key")
    settings.WIFI_CA_KEY_PASSWORD = "secret"
    return cert


def google_login(**overrides):
    """Run the whole social login pipeline with a fake response from Google."""
    data = {"sub": "123", "email": EMAIL, "email_verified": True, "name": "Alice", **overrides}
    backend = GoogleOAuth2(load_strategy())
    with patch.object(GoogleOAuth2, "user_data", return_value=data):
        return backend.do_auth("token")


def test_nt_hash():
    """Check against a well-known value."""
    assert radius.nt_hash("password") == "8846F7EAEE8FB117AD06BDD830B7586C"


def test_root_redirects_to_portal(client):
    """The root of the site redirects to the portal."""
    response = client.get("/")
    assert response.status_code == 302
    assert response.url == "/portal/"


@pytest.mark.parametrize("path", ["", "terms/", "password/", "certificate/", "apple-profile/", "test/"])
def test_login_required(client, path):
    """Anonymous users are sent to the login page."""
    for response in (client.get(f"/portal/{path}"), client.post(f"/portal/{path}")):
        assert response.status_code == 302
        assert response.url.startswith("/portal/login/")
    assert not RadCheck.objects.filter(attribute="NT-Password").exists()


def test_terms_required(client):
    """Users can't get credentials until they accept the terms."""
    client.force_login(User.objects.create_user("bob", "bob@example.com"), backend="portal.backends.RadiusBackend")
    assert client.post("/portal/password/").url == "/portal/terms/"
    assert client.get("/portal/certificate/").url == "/portal/terms/"
    assert not RadCheck.objects.filter(attribute="NT-Password").exists()
    assert client.get("/portal/terms/").status_code == 200
    assert client.post("/portal/terms/").url == "/portal/"
    assert client.get("/portal/").status_code == 200


def test_user_without_email(client):
    """A superuser without an email address must not create a blank RADIUS user."""
    client.force_login(User.objects.create_user("root"), backend="social_core.backends.google.GoogleOAuth2")
    assert client.post("/portal/password/").status_code == 403


def test_generate_password_and_login(user_client, client):
    """A new password is stored as a hash, replaces old ones, and can be used to log in."""
    RadCheck.objects.create(username="Alice@example.com", attribute="Cleartext-Password", op=":=", value="old")
    RadCheck.objects.create(username=EMAIL, attribute="Simultaneous-Use", op=":=", value="2")
    RadCheck.objects.create(username="bob@example.com", attribute="NT-Password", op=":=", value="other")

    # The user can't choose their own:
    response = user_client.post("/portal/password/", {"password": "chosen"})
    password = response.context["password"]
    assert re.fullmatch(f"[{radius.PASSWORD_ALPHABET}]{{20}}", password)
    assert password in response.text
    assert "no-store" in response.headers["Cache-Control"]
    assert set(RadCheck.objects.values_list("username", "attribute", "op", "value")) == {
        (EMAIL, "NT-Password", ":=", radius.nt_hash(password)),
        (EMAIL, "Service-Type", "!=", "Login-User"),
        (EMAIL, "Simultaneous-Use", ":=", "2"),
        ("bob@example.com", "NT-Password", ":=", "other"),
    }

    # Still logged in, but the password is not shown again:
    response = user_client.get("/portal/")
    assert response.status_code == 200
    assert password not in response.text

    client.logout()
    login = {"username": EMAIL, "password": "wrong"}
    assert client.post("/portal/login/", login).status_code == 200
    assert client.post("/portal/login/", {**login, "password": password}).url == "/portal/"
    assert client.get("/portal/").status_code == 200


def test_qr_payload():
    """Special characters are escaped."""
    assert qr.wifi_payload('a;b:c,d"e\\f', EMAIL, "pw") == (
        'WIFI:T:WPA2-EAP;S:a\\;b\\:c\\,d\\"e\\\\f;E:PEAP;PH2:MSCHAPV2;I:alice@example.com;P:pw;;'
    )


@pytest.mark.parametrize("ssid", [None, "", "Test <SSID>"])
def test_qr_code_shown_if_ssid_configured(user_client, settings, ssid):
    """The new password page has a QR code only if we know the SSID."""
    settings.WIFI_SSID = ssid
    response = user_client.post("/portal/password/")
    assert ("<svg" in response.text) == bool(ssid)
    if ssid:
        assert response.context["qr_svg"] == qr.wifi_qr_svg(ssid, EMAIL, response.context["password"])
        assert "Test &lt;SSID&gt;" in response.text


def test_new_password_invalidates_old(user_client, user):
    """Changing the password stops the old one working, and logs out other sessions."""
    old = user_client.post("/portal/password/").context["password"]
    other = type(user_client)()
    assert other.login(username=EMAIL, password=old)
    assert other.get("/portal/").status_code == 200

    user_client.post("/portal/password/")
    assert other.get("/portal/").status_code == 302
    assert not other.login(username=EMAIL, password=old)


def test_inactive_user_cannot_login(client, user):
    """Deactivated users can't log in with their Wi-Fi password."""
    radius.set_password(EMAIL, "pw")
    assert client.login(username="ALICE@example.com", password="pw")
    user.is_active = False
    user.save()
    assert not client.login(username=EMAIL, password="pw")


def test_certificate(user_client, ca):
    """The downloaded certificate opens with the displayed passphrase, and is trusted for client authentication."""
    page = user_client.get("/portal/certificate/")
    passphrase = page.context["passphrase"]
    assert passphrase in page.text
    assert user_client.get("/portal/certificate/").context["passphrase"] == passphrase

    response = user_client.post("/portal/certificate/")
    assert response.headers["Content-Type"] == "application/x-pkcs12"
    key, cert, extra = pkcs12.load_key_and_certificates(response.content, passphrase.encode())

    assert key.public_key() == cert.public_key()
    assert extra == [ca]
    assert cert.subject.rfc4514_string() == f"CN={EMAIL}"
    assert cert.not_valid_after_utc == ca.not_valid_after_utc  # capped, as it would otherwise outlive the CA
    cert.verify_directly_issued_by(ca)
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ]
    assert IssuedCertificate.objects.get().serial_number == f"{cert.serial_number:x}"


def test_certificates_disabled(user_client, settings):
    """Certificates are not offered if there's no CA."""
    settings.WIFI_CA_CERT_FILE = settings.WIFI_CA_KEY_FILE = None
    assert "/portal/certificate/" not in user_client.get("/portal/").text
    assert user_client.get("/portal/certificate/").status_code == 404


@pytest.mark.parametrize("server_names", [[], ["radius.example.com"]])
def test_apple_profile(user_client, ca, settings, server_names):
    """The profile sets up the network, trusts only the RADIUS server's CA, and is the same every time."""
    settings.WIFI_SSID = "Test <SSID>"
    settings.RADIUS_CA_CERT_FILE = settings.WIFI_CA_CERT_FILE
    settings.RADIUS_SERVER_NAMES = server_names
    assert "/portal/apple-profile/" in user_client.get("/portal/").text
    assert "/portal/apple-profile/" in user_client.post("/portal/password/").text

    response = user_client.get("/portal/apple-profile/")
    assert response.headers["Content-Type"] == "application/x-apple-aspen-config"
    assert user_client.get("/portal/apple-profile/").content == response.content

    cert, wifi = plistlib.loads(response.content)["PayloadContent"]
    assert cert["PayloadType"] == "com.apple.security.root"
    assert x509.load_der_x509_certificate(cert["PayloadContent"]) == ca
    assert wifi["SSID_STR"] == "Test <SSID>"
    eap = wifi["EAPClientConfiguration"]
    assert eap["UserName"] == EMAIL
    assert "UserPassword" not in eap
    assert eap["PayloadCertificateAnchorUUID"] == [cert["PayloadUUID"]]
    assert eap.get("TLSTrustedServerNames", []) == server_names


@pytest.mark.parametrize("ca_file", [None, "/nonexistent.pem"])
def test_apple_profile_without_ca(user_client, settings, ca_file):
    """If the CA is not included, the profile identifies the RADIUS server only by name, so the name is required."""
    settings.WIFI_SSID = "Test"
    settings.APPLE_PROFILE_INCLUDE_CA = False
    settings.RADIUS_CA_CERT_FILE = ca_file
    settings.RADIUS_SERVER_NAMES = ["radius.example.com"]
    [wifi] = plistlib.loads(user_client.get("/portal/apple-profile/").content)["PayloadContent"]
    assert wifi["EAPClientConfiguration"]["TLSTrustedServerNames"] == ["radius.example.com"]
    assert "PayloadCertificateAnchorUUID" not in wifi["EAPClientConfiguration"]

    settings.RADIUS_SERVER_NAMES = []
    assert "/portal/apple-profile/" not in user_client.get("/portal/").text
    assert user_client.get("/portal/apple-profile/").status_code == 404


@pytest.mark.parametrize("missing", ["RADIUS_CA_CERT_FILE", "WIFI_SSID"])
def test_apple_profile_disabled(user_client, ca, settings, missing):
    """Profiles are not offered if the RADIUS server's CA or the SSID is unknown."""
    settings.WIFI_SSID = "Test"
    settings.RADIUS_CA_CERT_FILE = settings.WIFI_CA_CERT_FILE
    setattr(settings, missing, "")
    assert "/portal/apple-profile/" not in user_client.get("/portal/").text
    assert "/portal/apple-profile/" not in user_client.post("/portal/password/").text
    assert user_client.get("/portal/apple-profile/").status_code == 404


def test_google_registration():
    """Logging in with Google creates a user, and returns the same one next time."""
    user = google_login()
    assert user.email == EMAIL
    assert not user.has_usable_password()
    assert google_login() == user


def test_google_links_existing_user():
    """Logging in with Google finds an existing user with the same email address."""
    existing = User.objects.create_superuser("root", EMAIL, "pw")
    assert google_login() == existing


@pytest.mark.parametrize("overrides", [{"email_verified": False}, {"email": "a" * 60 + "@example.com"}])
def test_google_unusable_email(overrides):
    """Unverified and overlong addresses are refused."""
    User.objects.create_superuser("root", EMAIL, "pw")
    with pytest.raises(AuthException):
        google_login(**overrides)


def test_google_domain_whitelist(settings):
    """Registration can be limited to certain domains."""
    settings.SOCIAL_AUTH_GOOGLE_OAUTH2_WHITELISTED_DOMAINS = ["example.org"]
    with pytest.raises(AuthForbidden):
        google_login()
    settings.SOCIAL_AUTH_GOOGLE_OAUTH2_WHITELISTED_DOMAINS = ["example.com"]
    assert google_login()


def login_ops(email=EMAIL):
    """Return the operators of a user's Service-Type checks."""
    rows = RadCheck.objects.filter(username=email, attribute="Service-Type", value="Login-User")
    return list(rows.values_list("op", flat=True))


def test_new_user_login_disabled():
    """New users get a check that stops them logging in to network devices, but logging in again doesn't reset it."""
    google_login()
    assert login_ops() == ["!="]
    radius.set_login_enabled(EMAIL, True)
    google_login()
    assert login_ops() == [":="]


def test_new_user_without_email():
    """Users without an email address have no RADIUS username, so they don't get a check."""
    User.objects.create_user("bob")
    assert not RadCheck.objects.exists()


def save_in_admin(client, user, **changes):
    """Load a user's admin page, and submit it with some changes. Returns the checkbox's old state."""
    url = f"/admin/auth/user/{user.pk}/change/"
    form = client.get(url).context["adminform"].form
    enabled = form["login_enabled"].value()
    data = {
        "username": user.username,
        "email": user.email,
        "is_active": "on",
        "date_joined_0": "2026-01-01",
        "date_joined_1": "00:00:00",
        "login_enabled": "on" if enabled else "",
        "mikrotik_group": form["mikrotik_group"].value(),
        "wifi_disabled": "on" if form["wifi_disabled"].value() else "",
        "wifi_disabled_message": form["wifi_disabled_message"].value(),
        **changes,
    }
    response = client.post(url, {k: v for k, v in data.items() if v})
    assert response.status_code == 302, response.context["errors"]
    return enabled


def test_admin_login_enabled(admin_client, user):
    """The checkbox shows and changes the operator, and saving without touching it changes nothing."""
    assert not save_in_admin(admin_client, user)
    assert login_ops() == ["!="]
    assert not save_in_admin(admin_client, user, login_enabled="on")
    assert login_ops() == [":="]
    assert save_in_admin(admin_client, user)
    assert login_ops() == [":="]
    assert save_in_admin(admin_client, user, login_enabled="")
    assert login_ops() == ["!="]


def test_admin_user_without_check(admin_client, user):
    """Users who have no check are unrestricted, so they're shown as enabled."""
    RadCheck.objects.all().delete()
    assert save_in_admin(admin_client, user, login_enabled="")
    assert login_ops() == ["!="]


def test_wifi_disabled(user_client, user):
    """Disabling a user's access deletes their password, and they're told why instead of being offered a new one."""
    admin_client = type(user_client)()
    admin_client.force_login(
        User.objects.create_superuser("root"),
        backend="django.contrib.auth.backends.ModelBackend",
    )
    passwords = RadCheck.objects.filter(attribute="NT-Password")
    radius.set_password("bob@example.com", "pw")
    user_client.post("/portal/password/")
    assert passwords.count() == 2

    save_in_admin(admin_client, user, wifi_disabled="on", wifi_disabled_message="Unpaid <bill>")
    assert passwords.get().username == "bob@example.com"
    assert login_ops() == ["!="]
    for response in (user_client.get("/portal/"), user_client.post("/portal/password/", follow=True)):
        assert "you cannot generate a new password" in response.text
        assert "Unpaid &lt;bill&gt;" in response.text
        assert '<button type="submit" class="btn btn-primary">Generate' not in response.text
    assert passwords.count() == 1

    # The message is optional, and saving the page again keeps the flag:
    save_in_admin(admin_client, user, wifi_disabled_message="")
    page = user_client.get("/portal/").text
    assert "you cannot generate a new password" in page
    assert "Unpaid" not in page

    save_in_admin(admin_client, user, wifi_disabled="")
    assert "cannot generate" not in user_client.get("/portal/").text
    assert user_client.post("/portal/password/").status_code == 200
    assert passwords.count() == 2


def test_wifi_disabled_certificate(user_client, user, ca, settings):
    """Disabled users can't get a certificate or an Apple profile, even by going straight to the URL."""
    settings.WIFI_SSID = "Test"
    settings.RADIUS_CA_CERT_FILE = settings.WIFI_CA_CERT_FILE
    PortalUser.objects.filter(user=user).update(wifi_disabled=True)
    page = user_client.get("/portal/").text
    assert "you cannot generate a new password or certificate" in " ".join(page.split())
    for path in ("/portal/certificate/", "/portal/apple-profile/"):
        assert path not in page
        assert user_client.get(path).url == "/portal/"
    assert user_client.post("/portal/certificate/").url == "/portal/"
    assert not IssuedCertificate.objects.exists()


def test_wifi_disabled_before_terms(admin_client):
    """A user can be disabled before accepting the terms, which doesn't accept them, and accepting keeps the flag."""
    bob = User.objects.create_user("bob", "bob@example.com")
    save_in_admin(admin_client, bob)
    assert not PortalUser.objects.exists()
    save_in_admin(admin_client, bob, wifi_disabled="on")
    client = type(admin_client)()
    client.force_login(bob, backend="social_core.backends.google.GoogleOAuth2")
    assert client.get("/portal/").url == "/portal/terms/"
    assert "cannot generate" in client.post("/portal/terms/", follow=True).text


def test_wifi_disabled_portal_user_admin(admin_client, user):
    """Setting the flag on the Portal users page deletes the password too."""
    radius.set_password(EMAIL, "pw")
    url = f"/admin/portal/portaluser/{user.portal_user.pk}/change/"
    assert admin_client.post(url, {"user": user.pk, "wifi_disabled": "on"}).status_code == 302
    assert not radius.has_password(EMAIL)


def test_admin_mikrotik_group(admin_client, user, settings):
    """The dropdown shows, changes and deletes the group, and leaves other users and attributes alone."""
    settings.MIKROTIK_GROUPS = ["read", "full"]
    radius.set_mikrotik_group("bob@example.com", "read")
    rows = RadReply.objects.filter(username=EMAIL, attribute="Mikrotik-Group")

    def choices():
        form = admin_client.get(f"/admin/auth/user/{user.pk}/change/").context["adminform"].form
        return [value for value, _ in form.fields["mikrotik_group"].choices], form["mikrotik_group"].value()

    assert choices() == (["", "read", "full"], "")
    save_in_admin(admin_client, user)
    assert not rows.exists()
    save_in_admin(admin_client, user, mikrotik_group="full")
    assert list(rows.values_list("op", "value")) == [(":=", "full")]
    # A value that isn't configured is still offered, and kept unless it's changed:
    rows.update(value="custom")
    assert choices() == (["", "read", "full", "custom"], "custom")
    save_in_admin(admin_client, user)
    assert rows.get().value == "custom"
    save_in_admin(admin_client, user, mikrotik_group="")
    assert not rows.exists()
    assert login_ops() == ["!="]
    assert radius.get_mikrotik_group("bob@example.com") == "read"


def test_admin_mikrotik_group_invalid(admin_client, user):
    """Groups that aren't configured are refused."""
    with pytest.raises(AssertionError, match="not one of the available choices"):
        save_in_admin(admin_client, user, mikrotik_group="invalid")
    assert not radius.get_mikrotik_group(EMAIL)


def test_admin_add_user(admin_client):
    """Users added in the admin have no email address at first, and are disabled when it's added."""
    data = {"username": "bob", "usable_password": "false"}
    assert admin_client.post("/admin/auth/user/add/", data).status_code == 302
    bob = User.objects.get(username="bob")
    assert not save_in_admin(admin_client, bob, email="Bob@example.com")
    assert login_ops("bob@example.com") == ["!="]


@pytest.mark.parametrize("password", [None, "pw"])
def test_admin_password_help_text(admin_client, password):
    """The admin explains which password this is, whether or not the user has one."""
    user = User.objects.create_user("bob", "bob@example.com", password)
    page = admin_client.get(f"/admin/auth/user/{user.pk}/change/").text
    assert "It does not change their password to login to the network (RADIUS)" in page


def test_admin_theme(admin_client):
    """The admin has the same navbar as the portal, including the link back to it, instead of Django's header."""
    pages = [admin_client.get(url).text for url in ("/admin/", "/admin/auth/user/", "/admin/auth/user/add/")]
    for page in [*pages, type(admin_client)().get("/admin/login/").text]:
        assert '<nav class="navbar' in page
        assert 'href="/portal/">Profile</a>' in page
        assert "admin-theme.css" in page
        assert 'id="header"' not in page
    for page in pages:
        assert "Change password" in page
        assert "Logout" in page
    # The navbar would be out of place in a popup window:
    assert '<nav class="navbar' not in admin_client.get("/admin/auth/group/add/?_popup=1").text


@pytest.mark.parametrize("url", ["", "https://www.example.org/"])
def test_website_link(admin_client, settings, url):
    """The navbar links to the organisation's website only if it's configured."""
    settings.WEBSITE_URL = url
    for page in (type(admin_client)().get("/portal/login/").text, admin_client.get("/admin/").text):
        assert ">Profile</a>" in page
        assert (">Website</a>" in page) == bool(url)
        assert f'href="{url}">Website</a>' in page or not url


def test_logo(admin_client, settings):
    """The navbar shows the configured logo, and the default one exists."""
    assert finders.find(settings.LOGO_FILE)
    settings.LOGO_FILE = "my logo.png"
    for page in (type(admin_client)().get("/portal/login/").text, admin_client.get("/admin/").text):
        assert '<img src="/static/my%20logo.png"' in page


def test_admin_template_blocks():
    """Our admin/base.html has all the blocks of Django's one, except for those that we deliberately leave out."""
    header = {"header", "branding", "usertools", "welcome-msg", "userlinks", "nav-global"}
    omitted = header | {"dark-mode-vars", "stylesheet_rtl"}
    theirs = Path(admin.__file__).parent / "templates/admin/base.html"
    ours = Path(__file__).parent / "templates/admin/base.html"
    blocks = [set(re.findall(r"{% block ([\w-]+)", path.read_text())) for path in (theirs, ours)]
    # The last two are in portal/base.html instead:
    assert blocks[0] - blocks[1] == omitted | {"title", "extrabody"}


def test_admin_view_only(client, user):
    """Staff who can only view users can open the page, although its form has no editable fields."""
    staff = User.objects.create_user("staff", is_staff=True)
    staff.user_permissions.add(Permission.objects.get(codename="view_user"))
    client.force_login(staff, backend="django.contrib.auth.backends.ModelBackend")
    assert client.get(f"/admin/auth/user/{user.pk}/change/").status_code == 200


@pytest.fixture
def staff():
    """Create a superuser with different Django and Wi-Fi passwords."""
    staff = User.objects.create_superuser(EMAIL, EMAIL, "django-pw")
    PortalUser.objects.create(
        user=staff,
        datetime_accepted=timezone.now(),
        version_accepted=settings.TERMS_CURRENT_VERSION,
    )
    radius.set_password(EMAIL, "wifi-pw")
    return staff


def google_complete(client, email):
    """Return from Google's login page as a certain user."""
    data = {"sub": email, "email": email, "email_verified": True, "name": "Test"}

    def auth_complete(backend, *args, **kwargs):
        return backend.do_auth("token", *args, **kwargs)

    with (
        patch.object(GoogleOAuth2, "auth_complete", auth_complete),
        patch.object(GoogleOAuth2, "user_data", return_value=data),
    ):
        return client.get("/social/complete/google-oauth2/", {"next": "/admin/"})


def test_admin_login_form(client, staff):
    """The admin login form accepts the Django password, but not the Wi-Fi password."""
    login = {"username": EMAIL, "password": "wifi-pw", "next": "/admin/"}
    response = client.post("/admin/login/", login)
    assert response.status_code == 200
    assert "use your Wi-Fi password here" in response.text
    assert client.get("/admin/").status_code == 302

    assert client.post("/admin/login/", {**login, "password": "django-pw"}).url == "/admin/"
    assert client.get("/admin/").status_code == 200


def test_admin_after_portal_login(client, staff):
    """Logging in to the portal with a Wi-Fi password doesn't give access to the admin."""
    assert client.post("/portal/login/", {"username": EMAIL, "password": "wifi-pw"}).url == "/portal/"
    assert client.get("/portal/").status_code == 200
    assert client.get("/admin/").status_code == 302

    # Generating a new password keeps the session, but doesn't change how it was started:
    assert client.post("/portal/password/").status_code == 200
    assert client.get("/portal/").status_code == 200
    assert client.get("/admin/").status_code == 302


def test_portal_refuses_django_password(client, staff):
    """The portal login form doesn't accept the Django password."""
    response = client.post("/portal/login/", {"username": EMAIL, "password": "django-pw"})
    assert response.status_code == 200
    assert "use your Django Admin password here" in response.text
    assert client.get("/portal/").status_code == 302


def test_portal_after_admin_login(client, staff):
    """Logging in to the admin with a Django password doesn't give access to the portal."""
    login = {"username": EMAIL, "password": "django-pw", "next": "/admin/"}
    assert client.post("/admin/login/", login).url == "/admin/"
    old_hash = RadCheck.objects.get(attribute="NT-Password").value
    for path in ["", "terms/", "password/", "certificate/", "apple-profile/", "test/"]:
        for response in (client.get(f"/portal/{path}"), client.post(f"/portal/{path}")):
            assert response.status_code == 302
            assert response.url.startswith("/portal/login/")
    assert RadCheck.objects.get(attribute="NT-Password").value == old_hash

    # The login page must not redirect back again, and the user can log in from there:
    assert client.get("/portal/login/").status_code == 200
    assert client.post("/portal/login/", {"username": EMAIL, "password": "wifi-pw"}).url == "/portal/"
    assert client.get("/portal/").status_code == 200


def test_admin_google_login(client, staff):
    """Staff can use Google, even if they're already logged in with their Wi-Fi password."""
    page = client.get("/admin/login/?next=/admin/auth/").text
    assert "/social/login/google-oauth2/?next=/admin/auth/" in page

    assert client.login(username=EMAIL, password="wifi-pw")
    assert client.get("/admin/").status_code == 302
    assert google_complete(client, EMAIL).url == "/admin/"
    assert client.get("/admin/").status_code == 200
    assert client.get("/portal/").status_code == 200  # Google works for both


def test_google_account_not_linked_to_current_user(client, staff):
    """Someone with a stolen Wi-Fi password can't link their own Google account to the user's account."""
    assert client.login(username=EMAIL, password="wifi-pw")
    google_complete(client, "mallory@example.com")
    assert not staff.social_auth.exists()
    assert client.get("/portal/terms/").context["user"].email == "mallory@example.com"
    assert client.get("/admin/").status_code == 302


@pytest.mark.parametrize("is_staff", [True, False])
def test_new_password_keeps_staff_django_password(user_client, user, is_staff):
    """Generating a Wi-Fi password removes the user's Django password, unless they're staff."""
    user.is_staff = is_staff
    user.set_password("django-pw")
    user.save()
    user_client.force_login(user, backend="social_core.backends.google.GoogleOAuth2")

    assert user_client.post("/portal/password/").status_code == 200
    user.refresh_from_db()
    assert user.check_password("django-pw") == is_staff
    assert user.has_usable_password() == is_staff
    assert user_client.get("/portal/").status_code == 200  # still logged in


NAS = {"nasname": "192.0.2.1", "shortname": "ap1", "type": "other", "secret": "s3cret-value"}


def test_admin_nas(admin_client):
    """RADIUS clients can be added, changed and deleted, without ever showing the secret."""
    url = "/admin/portal/nas/"
    assert admin_client.post(f"{url}add/", {**NAS, "secret": ""}).status_code == 200  # required
    assert admin_client.post(f"{url}add/", NAS).status_code == 302
    nas = Nas.objects.get()
    assert (nas.nasname, nas.secret, nas.server, nas.ports) == ("192.0.2.1", "s3cret-value", None, None)

    change = f"{url}{nas.pk}/change/"
    assert "ap1" in admin_client.get(url).text
    page = admin_client.get(change).text
    assert "restart it after making changes" in page
    assert "s3cret-value" not in page

    # A blank secret keeps the current one:
    assert admin_client.post(change, {**NAS, "secret": "", "shortname": "ap2"}).status_code == 302
    nas.refresh_from_db()
    assert (nas.shortname, nas.secret) == ("ap2", "s3cret-value")
    assert admin_client.post(change, {**NAS, "secret": "new"}).status_code == 302
    nas.refresh_from_db()
    assert nas.secret == "new"

    assert admin_client.post(f"{url}{nas.pk}/delete/", {"post": "yes"}).status_code == 302
    assert not Nas.objects.exists()


@pytest.mark.parametrize(
    ("name", "valid"),
    [
        ("192.0.2.0/24", True),
        ("2001:db8::1", True),
        ("ap-1.example.com", True),
        ("192.0.2.300", False),
        ("192.0.2.0/33", False),
        ("two words", False),
        ("192.0.2.9", False),  # already exists
    ],
)
def test_admin_nas_address(admin_client, name, valid):
    """Addresses that FreeRADIUS would refuse are not accepted, including duplicates."""
    Nas.objects.create(**{**NAS, "nasname": "192.0.2.9"})
    response = admin_client.post("/admin/portal/nas/add/", {**NAS, "nasname": name})
    assert response.status_code == (302 if valid else 200)
    assert Nas.objects.filter(nasname=name).exists() == (valid or name == "192.0.2.9")


def test_admin_nas_view_only(client):
    """Staff who can only view devices don't see their credentials."""
    nas = Nas.objects.create(**NAS, community="c0mmunity")
    staff = User.objects.create_user("staff", is_staff=True)
    staff.user_permissions.add(Permission.objects.get(codename="view_nas"))
    client.force_login(staff, backend="django.contrib.auth.backends.ModelBackend")
    response = client.get(f"/admin/portal/nas/{nas.pk}/change/")
    assert response.status_code == 200
    assert "192.0.2.1" in response.text
    assert "s3cret-value" not in response.text
    assert "c0mmunity" not in response.text


@pytest.fixture
def restart_log(settings, tmp_path):
    """Configure a restart command that writes a line to a file each time it runs, and return the file's path."""
    path = tmp_path / "log with spaces"
    code = "import sys; open(sys.argv[1], 'a').write('restarted\\n')"
    settings.RADIUS_RESTART_COMMAND = shlex.join([sys.executable, "-c", code, str(path)])
    return path


def test_nas_restart(admin_client, restart_log, django_capture_on_commit_callbacks):
    """Every change to the devices restarts FreeRADIUS once, after it's committed."""

    def post(path, data):
        """Submit a page, and return how many times the command has run in total."""
        with django_capture_on_commit_callbacks(using="radius", execute=True):
            before = restart_log.read_text() if restart_log.exists() else ""
            response = admin_client.post(f"/admin/portal/nas/{path}", data)
            assert response.status_code == 302
            assert (restart_log.read_text() if restart_log.exists() else "") == before  # not committed yet
        return restart_log.read_text().count("restarted")

    assert post("add/", NAS) == 1
    nas = Nas.objects.get()
    assert "saving changes restarts it" in admin_client.get(f"/admin/portal/nas/{nas.pk}/change/").text
    assert post(f"{nas.pk}/change/", {**NAS, "secret": ""}) == 1  # nothing changed
    assert post(f"{nas.pk}/change/", {**NAS, "secret": "new"}) == 2
    assert post(f"{nas.pk}/delete/", {"post": "yes"}) == 3

    several = [Nas.objects.create(**{**NAS, "nasname": f"192.0.2.{n}"}).pk for n in (1, 2, 3)]
    assert post("", {"action": "delete_selected", "_selected_action": several, "post": "yes"}) == 4
    assert not Nas.objects.exists()


@pytest.mark.django_db(databases=["default", "radius"], transaction=True)
@pytest.mark.parametrize(("status", "message"), [(0, "was told to restart"), (1, "restart FreeRADIUS failed")])
def test_nas_restart_message(admin_client, settings, status, message):
    """The administrator is told whether the restart worked, and the change is saved either way."""
    settings.RADIUS_RESTART_COMMAND = shlex.join([sys.executable, "-c", f"raise SystemExit({status})"])
    assert message in admin_client.post("/admin/portal/nas/add/", NAS, follow=True).text
    assert Nas.objects.exists()
    Nas.objects.all().delete()  # because this table is unmanaged, so it isn't emptied automatically


@pytest.mark.parametrize(
    "command",
    ["/nonexistent/command", "unmatched 'quote", "sleep 5", "sh -c 'echo oops; exit 3'"],
)
def test_restart_failure(settings, monkeypatch, caplog, command):
    """Failures are logged, but don't raise exceptions."""
    monkeypatch.setattr(radius, "RESTART_TIMEOUT", 0.5)
    settings.RADIUS_RESTART_COMMAND = command
    assert not radius.restart_server()
    assert "RADIUS_RESTART_COMMAND" in caplog.text
    assert ("oops" in caplog.text) == ("oops" in command)


@pytest.fixture
def eapol_test(settings, tmp_path, monkeypatch):
    """Configure a RADIUS server, and replace eapol_test with a script that saves its input and returns a function."""
    settings.RADIUS_HOST = "127.0.0.1"
    settings.RADIUS_SECRET = "s3cret pass"
    settings.RADIUS_CA_CERT_FILE = None

    def install(status=0, output=""):
        script = tmp_path / "eapol_test"
        script.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, re, sys\n"
            f"tmp = pathlib.Path({str(tmp_path)!r})\n"
            "config = pathlib.Path(sys.argv[1].removeprefix('-c')).read_text()\n"
            "(tmp / 'config').write_text(config)\n"
            "(tmp / 'args').write_text('\\n'.join(sys.argv[2:]))\n"
            "if key := re.search('private_key=(.*)', config):\n"
            "    (tmp / 'p12').write_bytes(pathlib.Path(bytes.fromhex(key[1]).decode()).read_bytes())\n"
            f"print({output!r})\n"
            f"sys.exit({status})\n",
        )
        script.chmod(0o755)
        return tmp_path

    monkeypatch.setenv("PATH", str(tmp_path))
    install()
    return install


REJECTED = "RADIUS message: code=3 (Access-Reject) identifier=9 length=44"


def test_test_password(user_client, eapol_test):
    """The user's password is tested as their own username, and can't inject other settings."""
    tmp_path = eapol_test()
    password = 'x"\n}\nidentity="bob"'
    response = user_client.post("/portal/test/", {"method": "password", "password": password, "username": "bob"})
    assert "It works!" in response.text
    assert password not in response.text
    config = (tmp_path / "config").read_text()
    assert f"identity={EMAIL.encode().hex()}\n" in config
    assert f"password={password.encode().hex()}\n" in config
    assert "bob" not in config
    assert (tmp_path / "args").read_text().split("\n")[:3] == ["-a127.0.0.1", "-p1812", "-ss3cret pass"]


@pytest.mark.parametrize(
    ("output", "message"),
    [
        (REJECTED, "refused your login"),
        ("CTRL-EVENT-EAP-TLS-CERT-ERROR reason=10 err='Domain mismatch'\n" + REJECTED, "own certificate is wrong"),
        ("EAPOL test timed out", "respond"),
        ("secret stuff", "run properly"),
    ],
)
def test_test_failures(user_client, eapol_test, caplog, output, message):
    """The user is told what kind of failure it was, but the output is not shown or logged as it contains passwords."""
    eapol_test(252, "password: hunter2\n" + output)
    response = user_client.post("/portal/test/", {"method": "password", "password": "hunter2"})
    assert message in response.text
    assert "hunter2" not in response.text + caplog.text
    assert "secret stuff" not in response.text + caplog.text


def test_test_password_rejected(user_client, eapol_test):
    """The user is told why their password was probably rejected."""
    eapol_test(252, REJECTED)
    data = {"method": "password", "password": "right"}
    assert "have a Wi-Fi password yet" in user_client.post("/portal/test/", data).text
    radius.set_password(EMAIL, "right")
    assert "Your password is right" in user_client.post("/portal/test/", data).text
    assert "your current Wi-Fi password" in user_client.post("/portal/test/", {**data, "password": "wrong"}).text


def test_test_tool_missing(user_client, eapol_test, caplog):
    """If eapol_test isn't installed, the user gets an error message and the log says why."""
    (eapol_test() / "eapol_test").unlink()
    response = user_client.post("/portal/test/", {"method": "password", "password": "x"})
    assert "run properly" in response.text
    assert "No such file or directory: 'eapol_test'" in caplog.text


def test_test_certificate(user_client, user, eapol_test, ca):
    """The user can upload a certificate from the portal and test it."""

    def post(bundle, passphrase="phrase"):
        file = SimpleUploadedFile("wifi.p12", bundle)
        return user_client.post("/portal/test/", {"method": "certificate", "bundle": file, "passphrase": passphrase})

    tmp_path = eapol_test()
    bundle = certificates.issue_certificate(user, EMAIL, "phrase")
    assert "open this file" in post(bundle, "wrong").text
    assert "open this file" in post(b"junk").text
    assert "too big" in post(b"x" * 100_001).text
    assert not (tmp_path / "config").exists()

    assert "It works!" in post(bundle).text
    assert (tmp_path / "p12").read_bytes() == bundle
    config = (tmp_path / "config").read_text()
    assert f"private_key_passwd={b'phrase'.hex()}\n" in config
    assert not Path(bytes.fromhex(re.search("private_key=(.*)", config)[1]).decode()).exists()

    eapol_test(252, REJECTED)
    assert "revoked" in post(bundle).text
    assert (
        "for bob@example.com, not for you"
        in post(
            certificates.issue_certificate(user, "bob@example.com", "phrase"),
        ).text
    )


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        ([], None),
        (["a.example.com", "b.example.com"], ("domain_match", "a.example.com;b.example.com")),
        (["*.example.com", "b.example.org"], ("domain_suffix_match", "example.com;b.example.org")),
    ],
)
def test_test_server_certificate(eapol_test, ca, settings, names, expected):
    """The server's certificate is checked if we know its CA."""
    settings.RADIUS_CA_CERT_FILE = settings.WIFI_CA_CERT_FILE
    settings.RADIUS_SERVER_NAMES = names
    assert eapol.test_password(EMAIL, "x") == eapol.Result.ACCEPTED
    config = (eapol_test() / "config").read_text()
    assert "ca_cert=" in config
    if expected:
        assert f"{expected[0]}={expected[1].encode().hex()}\n" in config
    else:
        assert "domain" not in config


def test_test_page_access(user_client, client, user, eapol_test, settings):
    """The page is only for enabled users, and only if the RADIUS server is configured."""
    response = user_client.get("/portal/test/")
    assert response.status_code == 200
    assert 'href="/portal/test/"' in response.text
    assert "Test certificate" not in response.text  # because they aren't configured

    PortalUser.objects.filter(user=user).update(wifi_disabled=True)
    assert user_client.get("/portal/test/").url == "/portal/"
    PortalUser.objects.filter(user=user).update(wifi_disabled=False)

    settings.RADIUS_HOST = ""
    assert user_client.get("/portal/test/").status_code == 404
    assert "/portal/test/" not in user_client.get("/portal/").text


def test_errors_are_logged(user_client, ca, settings):
    """Internal errors are logged to the console, even though DEBUG is disabled."""
    settings.DEBUG = False
    settings.WIFI_CA_KEY_FILE = "/nonexistent/ca.key"
    user_client.raise_request_exception = False
    [handler] = logging.getLogger("django").handlers
    old_stream = handler.setStream(io.StringIO())
    try:
        assert user_client.post("/portal/certificate/").status_code == 500
        output = handler.stream.getvalue()
    finally:
        handler.setStream(old_stream)
    assert "Internal Server Error: /portal/certificate/" in output
    assert "Traceback" in output
    assert "No such file or directory: '/nonexistent/ca.key'" in output
