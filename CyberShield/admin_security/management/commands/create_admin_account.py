import os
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
    help = "Create or securely recover the authorized Cyber Shield staff account."

    def add_arguments(self, parser):
        parser.add_argument(
            "--grant-business-access", action="store_true",
            help="Grant the existing founder view, add and change on five business models only.",
        )

    @transaction.atomic
    def grant_business_access(self):
        from django.contrib.auth.models import Permission

        users = get_user_model()._default_manager.select_for_update().filter(
            email__iexact=ADMIN_EMAIL
        )
        matches = list(users[:2])
        if len(matches) != 1:
            raise CommandError("Expected one existing founder account. No changes made.")
        user = matches[0]
        if not (
            user.is_active and user.is_staff and not user.is_superuser
            and user.get_username().casefold() == ADMIN_EMAIL.casefold()
            and AdminAccountProfile.objects.filter(user=user, role=ADMIN_ROLE).exists()
        ):
            raise CommandError("Founder account checks failed. No changes made.")
        grants = []
        for model in ("client", "enquiry", "project", "employee", "serviceentry"):
            for action in ("view", "add", "change"):
                try:
                    grants.append(Permission.objects.get(
                        content_type__app_label="business", content_type__model=model,
                        codename=f"{action}_{model}",
                    ))
                except Permission.DoesNotExist as exc:
                    raise CommandError("Missing business permissions. Check migrations.") from exc
        user.user_permissions.add(*grants)
        self.stdout.write(self.style.SUCCESS("Founder business permissions applied."))

    def handle(self, *args, **options):
        if options.get("grant_business_access"):
            return self.grant_business_access()
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        username_field = user_model.USERNAME_FIELD
        existing = user_model._default_manager.filter(
            **{f"{email_field}__iexact": ADMIN_EMAIL}
        ).first()

        password = os.environ.get("CYBERSHIELD_ADMIN_PASSWORD", "")
        rotate_existing = (
            os.environ.get("CYBERSHIELD_ADMIN_RESET_PASSWORD", "").strip().lower()
            == "true"
        )

        if existing:
            if not existing.is_active or not existing.is_staff:
                raise CommandError(
                    "An account already uses the authorized admin email but is not an "
                    "active staff account. No account changes were made."
                )
            if password and rotate_existing:
                try:
                    validate_password(password, user=existing)
                except ValidationError as exc:
                    raise CommandError(
                        "CYBERSHIELD_ADMIN_PASSWORD does not meet password policy."
                    ) from exc
                existing.set_password(password)
                existing.save(update_fields=["password"])
                self.stdout.write(
                    self.style.SUCCESS("Authorized admin password securely reset.")
                )
            else:
                self.stdout.write(
                    self.style.SUCCESS(
                        f"The authorized staff account already exists for {ADMIN_EMAIL}; "
                        "its password was not changed."
                    )
                )
            if not hasattr(existing, "admin_account_profile"):
                AdminAccountProfile.objects.get_or_create(
                    user=existing, defaults={"role": ADMIN_ROLE}
                )
            return

        if not password:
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
            raise CommandError("The admin password does not meet password policy.") from exc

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
