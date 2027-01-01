from django.db import migrations


def backfill_business_identifiers(apps, schema_editor):
    database = schema_editor.connection.alias
    Client = apps.get_model("business", "Client")
    Project = apps.get_model("business", "Project")

    used_client_ids = set(
        Client.objects.using(database)
        .exclude(client_id="")
        .values_list("client_id", flat=True)
    )
    for client in (
        Client.objects.using(database)
        .filter(client_id="")
        .order_by("pk")
        .iterator()
    ):
        base_id = f"CS-C-{client.pk:05d}"
        client_id = base_id
        suffix = 1
        while client_id in used_client_ids:
            client_id = f"{base_id}-{suffix}"
            suffix += 1
        Client.objects.using(database).filter(pk=client.pk).update(
            client_id=client_id
        )
        used_client_ids.add(client_id)

    used_project_codes = set(
        Project.objects.using(database)
        .exclude(project_code="")
        .values_list("project_code", flat=True)
    )
    for project in (
        Project.objects.using(database)
        .filter(project_code="")
        .order_by("pk")
        .iterator()
    ):
        year = project.created_at.year if project.created_at else 2000
        base_code = f"CS-{year}-{project.pk:03d}"
        project_code = base_code
        suffix = 1
        while project_code in used_project_codes:
            project_code = f"{base_code}-{suffix}"
            suffix += 1
        Project.objects.using(database).filter(pk=project.pk).update(
            project_code=project_code
        )
        used_project_codes.add(project_code)


class Migration(migrations.Migration):
    dependencies = [
        ("business", "0009_seed_admin_roles"),
    ]

    operations = [
        migrations.RunPython(backfill_business_identifiers, migrations.RunPython.noop),
    ]
