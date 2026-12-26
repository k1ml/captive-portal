"""URL routes for the Portal app."""

from django.contrib.auth.views import LogoutView
from django.urls import path

from . import views

app_name = "portal"

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", views.Login.as_view(), name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),
    path("terms/", views.terms, name="terms"),
    path("password/", views.password, name="password"),
    path("apple-profile/", views.apple_profile, name="apple_profile"),
    path("certificate/", views.certificate, name="certificate"),
    path("test/", views.test, name="test"),
]
