from django.db import migrations


ROLE_NAMES = (
    "Admin",
    "Project Manager",
    "Developer",
    "Security Tester",
    "Team Manager",
    "Finance Manager",
    "Digital Marketing Manager",
    "Staff",
    "Read-Only User",
)


def create_roles(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    for name in ROLE_NAMES:
        Group.objects.get_or_create(name=name)


class Migration(migrations.Migration):
    dependencies = [
        ("auth", "0012_alter_user_first_name_max_length"),
        ("business", "0008_enterprise_dashboard_fields"),
    ]

    operations = [
        migrations.RunPython(create_roles, migrations.RunPython.noop),
    ]
