"""Pytest configuration."""

import pytest
from django.db import connections


@pytest.fixture(scope="session")
def django_db_setup(django_db_setup, django_db_blocker):
    """Create the FreeRADIUS tables in the test database, as FreeRADIUS's own schema would in production."""
    from portal.models import Nas, RadCheck, RadReply

    with django_db_blocker.unblock(), connections["radius"].schema_editor() as editor:
        editor.create_model(RadCheck)
        editor.create_model(RadReply)
        editor.create_model(Nas)
