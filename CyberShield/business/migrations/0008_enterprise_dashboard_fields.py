from decimal import Decimal

from django.db import migrations, models
import django.core.validators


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
        ("business", "0007_clientfeedback"),
    ]

    operations = [
        migrations.AddField(
            model_name="client",
            name="client_id",
            field=models.CharField(blank=True, max_length=30),
        ),
        migrations.AddField(
            model_name="project",
            name="project_code",
            field=models.CharField(blank=True, max_length=30),
        ),
        migrations.AddField(
            model_name="project",
            name="advance_payment",
            field=models.DecimalField(
                decimal_places=2,
                default=Decimal("0.00"),
                max_digits=12,
                validators=[django.core.validators.MinValueValidator(Decimal("0.00"))],
            ),
        ),
        migrations.AddField(
            model_name="project",
            name="pending_payment",
            field=models.DecimalField(
                decimal_places=2,
                default=Decimal("0.00"),
                max_digits=12,
                validators=[django.core.validators.MinValueValidator(Decimal("0.00"))],
            ),
        ),
        migrations.AddField(
            model_name="project",
            name="commercial_status",
            field=models.CharField(blank=True, max_length=120),
        ),
        migrations.AddField(
            model_name="project",
            name="github_url",
            field=models.URLField(blank=True, max_length=500),
        ),
        migrations.AddField(
            model_name="project",
            name="demo_url",
            field=models.URLField(blank=True, max_length=500),
        ),
        migrations.AddField(
            model_name="project",
            name="production_url",
            field=models.URLField(blank=True, max_length=500),
        ),
        migrations.AlterField(
            model_name="project",
            name="status",
            field=models.CharField(
                choices=[
                    ("planned", "Planned"),
                    ("pending", "Pending"),
                    ("active", "Active"),
                    ("in_progress", "In progress"),
                    ("demo_ready", "Demo Ready"),
                    ("under_review", "Under review"),
                    ("on_hold", "On hold"),
                    ("completed", "Completed"),
                    ("cancelled", "Cancelled"),
                ],
                default="planned",
                max_length=16,
            ),
        ),
        migrations.RunPython(backfill_business_identifiers, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="client",
            name="client_id",
            field=models.CharField(blank=True, max_length=30, unique=True),
        ),
        migrations.AlterField(
            model_name="project",
            name="project_code",
            field=models.CharField(blank=True, max_length=30, unique=True),
        ),
    ]
