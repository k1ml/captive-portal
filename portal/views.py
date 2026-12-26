"""Portal app views."""

from functools import wraps

from cryptography.x509.oid import NameOID
from django.conf import settings
from django.contrib.auth import BACKEND_SESSION_KEY, update_session_auth_hash
from django.contrib.auth.models import AnonymousUser
from django.contrib.auth.views import LoginView, redirect_to_login
from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters
from social_django.views import complete

from portal import apple, certificates, eapol, qr, radius
from portal.backends import DJANGO_BACKEND
from portal.forms import CertificateTestForm, LoginForm, PasswordTestForm
from portal.models import PortalUser


def is_portal_session(request):
    """Check that the user is logged in, and not with their Django password, which is only for the admin system."""
    return request.user.is_authenticated and request.session.get(BACKEND_SESSION_KEY) != DJANGO_BACKEND


def portal_login_required(view):
    """Require the user to have logged in with Google or their Wi-Fi password before using a view."""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not is_portal_session(request):
            return redirect_to_login(request.get_full_path())
        return view(request, *args, **kwargs)

    return wrapper


class Login(LoginView):
    """Asks the user to enter login details or choose a social login method."""

    template_name = "portal/login.html"
    authentication_form = LoginForm

    def dispatch(self, request, *args, **kwargs):
        """Skip the login page if the user is already logged in, but not if it's only to the admin system."""
        self.redirect_authenticated_user = is_portal_session(request)
        return super().dispatch(request, *args, **kwargs)


@never_cache
def social_complete(request, backend):
    """
    Finish logging in with Google, ignoring any user who is already logged in.

    Otherwise social_django would link the Google account to that user, whatever its email address. Someone who had only
    their Wi-Fi password could then log in with Google as them, and so get into the admin system.
    """
    request.user = AnonymousUser()
    return complete(request, backend)


def terms_required(view):
    """Require the user to be logged in, and to have accepted the current terms, before using a view."""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not request.user.email:
            raise PermissionDenied("Your account has no email address, which is needed for Wi-Fi access.")
        accepted = PortalUser.objects.filter(user=request.user, version_accepted=settings.TERMS_CURRENT_VERSION)
        if not accepted.exists():
            return redirect("portal:terms")
        return view(request, *args, **kwargs)

    return portal_login_required(wrapper)


def wifi_access_required(view):
    """Require the user to have accepted the terms, and not to be disabled, before using a view."""

    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if request.user.portal_user.wifi_disabled:
            return redirect("portal:home")  # which explains why
        return view(request, *args, **kwargs)

    return terms_required(wrapper)


@portal_login_required
def terms(request):
    """Ask the user to accept the terms and conditions."""
    if request.method == "POST":
        PortalUser.objects.update_or_create(
            user=request.user,
            defaults={"datetime_accepted": timezone.now(), "version_accepted": settings.TERMS_CURRENT_VERSION},
        )
        return redirect("portal:home")
    return render(request, "portal/terms.html")


@terms_required
def home(request):
    """The user's home page, where they can manage their credentials."""
    username = radius.radius_username(request.user)
    context = {
        "username": username,
        "portal_user": request.user.portal_user,
        "has_password": radius.has_password(username),
        "certificates_enabled": certificates.is_configured(),
        "apple_profile_enabled": apple.is_configured(),
    }
    return render(request, "portal/home.html", context)


@never_cache
@wifi_access_required
def password(request):
    """Generate a new password, and show it to the user this once."""
    if request.method != "POST":  # e.g. redirected back here after logging in again
        return redirect("portal:home")

    username = radius.radius_username(request.user)
    new_password = radius.generate_password()
    radius.set_password(username, new_password)

    # Staff may have a separate Django password for the admin system, so leave that alone. For everyone else, remove any
    # Django password. Setting a new unusable one also changes the session hash, which logs out any other sessions that
    # might have been opened with the old Wi-Fi password.
    if not (request.user.is_staff and request.user.has_usable_password()):
        request.user.set_unusable_password()
        request.user.save(update_fields=["password"])
        update_session_auth_hash(request, request.user)

    # We can only offer a QR code here, because we don't know the password later:
    ssid = settings.WIFI_SSID
    context = {
        "username": username,
        "password": new_password,
        "ssid": ssid,
        "apple_profile_enabled": apple.is_configured(),
        "qr_svg": qr.wifi_qr_svg(ssid, username, new_password) if ssid else None,
    }
    return render(request, "portal/password.html", context)


@never_cache
@wifi_access_required
def apple_profile(request):
    """Download a configuration profile for Apple devices."""
    if not apple.is_configured():
        raise Http404("Apple configuration profiles are not configured")
    return HttpResponse(
        apple.wifi_profile(radius.radius_username(request.user)),
        content_type="application/x-apple-aspen-config",
        headers={"Content-Disposition": 'attachment; filename="wifi.mobileconfig"'},
    )


@never_cache
@wifi_access_required
def certificate(request):
    """Show the passphrase for a certificate (GET), then generate and download the certificate (POST)."""
    if not certificates.is_configured():
        raise Http404("Certificates are not configured")

    # The passphrase has to be shown on a page, because the response to the POST is the file itself. Keep it for the
    # whole session so that it's still right if the user has several tabs open or downloads more than once.
    if "certificate_passphrase" not in request.session:
        request.session["certificate_passphrase"] = radius.generate_password()
    passphrase = request.session["certificate_passphrase"]
    username = radius.radius_username(request.user)

    if request.method == "POST":
        bundle = certificates.issue_certificate(request.user, username, passphrase)
        return HttpResponse(
            bundle,
            content_type="application/x-pkcs12",
            headers={"Content-Disposition": 'attachment; filename="wifi-certificate.p12"'},
        )

    context = {"username": username, "passphrase": passphrase, "valid_days": settings.WIFI_CERT_VALID_DAYS}
    return render(request, "portal/certificate.html", context)


# What to tell the user about each result of a test, and the colour to show it in:
TEST_RESULTS = {
    eapol.Result.ACCEPTED: ("success", "It works!", "The server accepted your login."),
    eapol.Result.REJECTED: ("danger", "The server refused your login.", ""),
    eapol.Result.UNTRUSTED_SERVER: (
        "danger",
        "The server's own certificate is wrong.",
        "This isn't a problem with your credentials, but your devices might refuse to connect. Please tell an "
        "administrator.",
    ),
    eapol.Result.NO_RESPONSE: (
        "warning",
        "The server didn't respond.",
        "This isn't a problem with your credentials. Please try again later, or tell an administrator.",
    ),
    eapol.Result.ERROR: (
        "warning",
        "The test didn't run properly.",
        "This isn't a problem with your credentials. Please tell an administrator.",
    ),
}


def explain_password_rejection(username, password):
    """Suggest why the server refused a password."""
    if not radius.has_password(username):
        return "You don't have a Wi-Fi password yet. You can generate one on your profile page."
    if not radius.check_password(username, password):
        return "That isn't your current Wi-Fi password. You can generate a new one on your profile page."
    return "Your password is right, so something else is wrong. Please tell an administrator."


def explain_certificate_rejection(username, cert):
    """Suggest why the server refused a certificate."""
    if cert.not_valid_after_utc < timezone.now():
        return f"Your certificate expired on {cert.not_valid_after_utc:%d %B %Y}. You need to get a new one."
    names = [name.value for name in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if username not in names:
        return f"This certificate is for {', '.join(names) or 'an unknown user'}, not for you."
    return "It might have been revoked, or issued by a different authority. Try getting a new one."


@sensitive_post_parameters("password", "passphrase")
@never_cache
@wifi_access_required
def test(request):
    """Let the user test their own password or certificate against the real RADIUS server."""
    if not eapol.is_configured():
        raise Http404("The RADIUS server is not configured")

    username = radius.radius_username(request.user)
    method = request.POST.get("method")
    password_form = PasswordTestForm(request.POST if method == "password" else None)
    certificate_form = None
    if certificates.is_configured():
        is_submitted = method == "certificate"
        certificate_form = CertificateTestForm(*((request.POST, request.FILES) if is_submitted else ()))

    context = {"username": username, "password_form": password_form, "certificate_form": certificate_form}
    result = explanation = None
    if password_form.is_valid():
        password = password_form.cleaned_data["password"]
        result = eapol.test_password(username, password)
        if result == eapol.Result.REJECTED:
            explanation = explain_password_rejection(username, password)
    elif certificate_form and certificate_form.is_valid():
        data = certificate_form.cleaned_data
        result = eapol.test_certificate(username, data["bundle"], data["passphrase"])
        if result == eapol.Result.REJECTED:
            explanation = explain_certificate_rejection(username, data["certificate"])
    if result:
        level, title, detail = TEST_RESULTS[result]
        context |= {"level": level, "result": title, "detail": explanation or detail}
    return render(request, "portal/test.html", context)
