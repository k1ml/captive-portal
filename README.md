# Marmalade Lane Captive Portal

This Django webapp provides the captive portal for Wi-Fi authentication and signup.

It lives at: https://github.com/marmaladelane/captive-portal.

Django settings are in `capital/settings.py`.

The main "Django app" is called `portal` and lives in the `capital/portal` subdirectory.

## Getting started

This app is under development, there are no deployment instructions yet.

To get started with development:

* [Install PDM](https://pdm-project.org/en/latest/#installation) for your OS.
* git clone https://github.com/marmaladelane/captive-portal
* cd captive-portal
* pdm install -G dev
* pdm run pytest
* pdm run manage.py runserver
* Open http://127.0.0.1:8000/ in your browser.

You can also checkout the Django built-in admin system:

* Create a user if necessary: `pdm run manage.py createsuperuser`
* Open http://127.0.0.1:8000/admin/ in your browser.