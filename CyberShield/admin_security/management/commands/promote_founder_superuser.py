from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from business.models import AdminActivity


FOUNDER_USERNAME = "rriscrazy@gmail.com"
FOUNDER_EMAIL = "rriscrazy@gmail.com"
FOUNDER_NAME = "Rajeev Rathour"


class Command(BaseCommand):
    help = "Promote the identity-verified founder account to Django superuser."

    def add_arguments(self, parser):
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Apply the privilege change; without this flag, only verify identity.",
        )
    def handle(self, *args, **options):
        User = get_user_model()
        email_field = User.get_email_field_name()
        username_field = User.USERNAME_FIELD
        matches = list(User._default_manager.filter(
            **{
                f"{username_field}__iexact": FOUNDER_USERNAME,
                f"{email_field}__iexact": FOUNDER_EMAIL,
            }
        )[:2])

        if (
            len(matches) != 1
            or matches[0].get_full_name().strip() != FOUNDER_NAME
        ):
            raise CommandError(
                "Exactly one account must match the configured founder username, "
                "email, and full name. "
                "No account changes were made."
            )
        account = matches[0]

        already_provisioned = (
            account.is_active and account.is_staff and account.is_superuser
        )
        if already_provisioned:
            self.stdout.write(
                self.style.SUCCESS(
                    f"Verified founder account {FOUNDER_USERNAME} is already an "
                    "active Django superuser; no changes were needed."
                )
            )
            return

        if not options["apply"]:
            self.stdout.write(
                f"Dry run: verified {FOUNDER_USERNAME}; would enable active staff "
                "superuser access without changing the password or profile."
            )
            self.stdout.write("Run with --apply to make the change.")
            return

        with transaction.atomic():
            account = User._default_manager.select_for_update().get(pk=account.pk)
            password_hash = account.password
            if not (account.is_active and account.is_staff and account.is_superuser):
                account.is_active = True
                account.is_staff = True
                account.is_superuser = True
                account.save(update_fields=["is_active", "is_staff", "is_superuser"])
                AdminActivity.objects.create(
                    user=account.get_username(),
                    action="superuser_granted",
                    object_type="auth.user",
                    object_id=str(account.pk),
                )
            verified = User._default_manager.get(pk=account.pk)
            if (
                not verified.is_active
                or not verified.is_staff
                or not verified.is_superuser
                or verified.password != password_hash
            ):
                raise CommandError(
                    "Superuser verification failed; all changes were rolled back."
                )

        self.stdout.write(
            self.style.SUCCESS(
                f"Verified founder account {FOUNDER_USERNAME} now has active "
                "Django superuser access. Existing password and profile were preserved."
            )
        )
