"""
URL configuration for capital project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/6.0/topics/http/urls/

Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""

from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView

from portal.views import social_complete

urlpatterns = [
    path("", RedirectView.as_view(pattern_name="portal:home")),
    path("admin/", admin.site.urls),
    path("portal/", include("portal.urls", namespace="portal")),
    path("social/complete/<str:backend>/", social_complete),  # overrides the one in social_django.urls
    path("social/", include("social_django.urls", namespace="social")),
]
