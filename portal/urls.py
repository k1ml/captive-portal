"""URL routes for the Portal app."""

from django.urls import path

from . import views

app_name = "portal"

urlpatterns = [
    path("", views.index, name="index"),
    path("logged_in/", views.logged_in, name="logged_in"),
]
