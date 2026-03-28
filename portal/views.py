"""Portal app views."""

from django.http import HttpResponse
from django.shortcuts import render


def index(request):
    """App homepage, NOT the captive portal."""
    return HttpResponse("Hello, world. You're at the polls index.")
