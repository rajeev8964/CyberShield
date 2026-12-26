from getpass import getpass

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction

from admin_security.models import AdminAccountProfile


ADMIN_EMAIL = "rriscrazy@gmail.com"
ADMIN_FIRST_NAME = "Rajeev"
ADMIN_LAST_NAME = "Rathour"
ADMIN_ROLE = "Founder & CEO"


class Command(BaseCommand):
    help = "Create the authorized Cyber Shield staff account with a privately entered password."

    def handle(self, *args, **options):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        username_field = user_model.USERNAME_FIELD
        existing = user_model._default_manager.filter(
            **{f"{email_field}__iexact": ADMIN_EMAIL}
        ).first()
        if existing:
            if existing.is_active and existing.is_staff:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"The authorized staff account already exists for {ADMIN_EMAIL}; "
                        "no changes were made."
                    )
                )
                return
            raise CommandError(
                "An account already uses this email but is not an active staff account. "
                "No account changes were made."
            )

        password = getpass("Set the initial admin password (input hidden): ")
        confirmation = getpass("Confirm the admin password (input hidden): ")
        if not password or password != confirmation:
            raise CommandError("The password is empty or the confirmation does not match.")

        user_data = {
            username_field: ADMIN_EMAIL,
            email_field: ADMIN_EMAIL,
            "first_name": ADMIN_FIRST_NAME,
            "last_name": ADMIN_LAST_NAME,
        }
        candidate = user_model(**user_data, is_active=True, is_staff=True, is_superuser=False)
        try:
            validate_password(password, user=candidate)
        except ValidationError as exc:
            raise CommandError(str(exc)) from exc

        try:
            with transaction.atomic():
                user = user_model._default_manager.create_user(
                    password=password,
                    is_active=True,
                    is_staff=True,
                    is_superuser=False,
                    **user_data,
                )
                AdminAccountProfile.objects.create(user=user, role=ADMIN_ROLE)
        except IntegrityError as exc:
            raise CommandError(
                "The account could not be created because it conflicts with existing data. "
                "No partial account was saved."
            ) from exc

        self.stdout.write(
            self.style.SUCCESS(
                f"Active staff account created for {ADMIN_EMAIL} "
                f"({ADMIN_FIRST_NAME} {ADMIN_LAST_NAME}, {ADMIN_ROLE})."
            )
        )
