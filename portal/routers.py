"""Database routing for the Portal app."""


class RadiusRouter:
    """Sends RadCheck and RadReply queries to the FreeRADIUS database, and keeps Django's own tables out of it."""

    def db_for_read(self, model, **hints):
        """Choose the database to read a model from."""
        return "radius" if model._meta.label in {"portal.RadCheck", "portal.RadReply"} else None

    db_for_write = db_for_read

    def allow_migrate(self, db, app_label, **hints):
        """Never migrate the FreeRADIUS database, because we don't own its schema."""
        return False if db == "radius" else None
