from django.db import migrations


def backfill_calling_client_records(apps, schema_editor):
    Client = apps.get_model("business", "Client")
    InterestedClientRequest = apps.get_model("business", "InterestedClientRequest")
    Enquiry = apps.get_model("business", "Enquiry")
    database = schema_editor.connection.alias

    clients = list(Client.objects.using(database).order_by("pk"))
    email_ids = {}
    phone_ids = {}

    def digits(value):
        return "".join(character for character in (value or "") if character.isdigit())

    for client in clients:
        if client.email:
            email_ids.setdefault(client.email.casefold(), client.pk)
        if digits(client.phone):
            phone_ids.setdefault(digits(client.phone), client.pk)

    for request in InterestedClientRequest.objects.using(database).order_by("pk").iterator():
        client = (
            Client.objects.using(database).filter(pk=request.client_id).first()
            if request.client_id
            else None
        )
        if client is None and request.email:
            client_id = email_ids.get(request.email.casefold())
            if client_id:
                client = Client.objects.using(database).get(pk=client_id)
        if client is None and request.contact_number:
            client_id = phone_ids.get(digits(request.contact_number))
            if client_id:
                client = Client.objects.using(database).get(pk=client_id)
        if client is None:
            client_id = f"CS-CR-{request.pk:06d}"
            suffix = 1
            while Client.objects.using(database).filter(client_id=client_id).exists():
                client_id = f"CS-CR-{request.pk:06d}-{suffix}"
                suffix += 1
            client = Client.objects.using(database).create(
                client_id=client_id,
                name=request.client_name,
                company=request.business_name,
                email=request.email,
                phone=request.contact_number,
                address=request.location,
                status="prospect",
                source="calling_executive",
                approval_status="pending",
                created_by_employee_id=request.executive_id,
                requirements=request.project_requirements,
                notes=request.additional_notes,
            )
        else:
            changed_fields = []
            if not client.created_by_employee_id:
                client.created_by_employee_id = request.executive_id
                changed_fields.append("created_by_employee")
            if client.approval_status == "not_required":
                client.approval_status = "pending"
                changed_fields.append("approval_status")
            if not client.client_id:
                client.client_id = f"CS-CR-{request.pk:06d}"
                suffix = 1
                while Client.objects.using(database).filter(
                    client_id=client.client_id
                ).exclude(pk=client.pk).exists():
                    client.client_id = f"CS-CR-{request.pk:06d}-{suffix}"
                    suffix += 1
                changed_fields.append("client_id")
            if changed_fields:
                client.save(using=database, update_fields=changed_fields)
        if request.client_id != client.pk:
            request.client_id = client.pk
            request.save(using=database, update_fields=["client"])
        if request.enquiry_id:
            Enquiry.objects.using(database).filter(
                pk=request.enquiry_id,
                client__isnull=True,
            ).update(client_id=client.pk)
        if client.email:
            email_ids.setdefault(client.email.casefold(), client.pk)
        if digits(client.phone):
            phone_ids.setdefault(digits(client.phone), client.pk)

    for client in Client.objects.using(database).filter(
        calling_requests__isnull=False
    ).distinct():
        request_statuses = set(
            InterestedClientRequest.objects.using(database)
            .filter(client_id=client.pk)
            .values_list("status", flat=True)
        )
        if "approved" in request_statuses:
            approval_status = "approved"
        elif "pending" in request_statuses:
            approval_status = "pending"
        elif "rejected" in request_statuses:
            approval_status = "rejected"
        else:
            continue
        if client.approval_status != approval_status:
            Client.objects.using(database).filter(pk=client.pk).update(
                approval_status=approval_status
            )


class Migration(migrations.Migration):
    dependencies = [
        ("business", "0020_callingadminnotification_record_url_and_more"),
    ]

    operations = [
        migrations.RunPython(
            backfill_calling_client_records,
            migrations.RunPython.noop,
        ),
    ]
