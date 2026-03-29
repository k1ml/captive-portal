"""Portal app views."""

from django.http import HttpResponse
from django.shortcuts import render


def index(request):
    """App homepage, NOT the captive portal."""
    context = {}
    return render(request, "portal/index.html", context)


def logged_in(request):
    """Google OAuth2 login successful."""
    context = {}
    return render(request, "portal/logged_in.html", context)
