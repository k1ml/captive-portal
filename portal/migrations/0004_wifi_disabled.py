from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("portal", "0003_password_disabled"),
    ]

    operations = [
        migrations.RenameField("portaluser", "password_disabled", "wifi_disabled"),
        migrations.RenameField("portaluser", "password_disabled_message", "wifi_disabled_message"),
        migrations.AlterField(
            model_name="portaluser",
            name="wifi_disabled",
            field=models.BooleanField(
                default=False,
                help_text="Delete this user's Wi-Fi password, and stop them getting a new password or certificate in the portal. This doesn't revoke certificates that they already have. Clearing it doesn't restore the old password.",
                verbose_name="Wi-Fi access disabled",
            ),
        ),
        migrations.AlterField(
            model_name="portaluser",
            name="wifi_disabled_message",
            field=models.TextField(
                blank=True,
                help_text="Shown to the user in the portal while their access is disabled, to explain why (optional).",
                verbose_name="message to user",
            ),
        ),
    ]
