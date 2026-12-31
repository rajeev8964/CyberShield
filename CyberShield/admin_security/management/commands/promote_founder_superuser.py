from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from business.models import AdminActivity
from admin_security.founder_identity import FOUNDER_EMAIL, FOUNDER_NAME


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
        matches = list(
            User._default_manager.filter(
                **{f"{email_field}__iexact": FOUNDER_EMAIL}
            )[:2]
        )

        if (
            len(matches) != 1
            or matches[0].get_full_name().strip() != FOUNDER_NAME
        ):
            raise CommandError(
                "Exactly one account must match the configured founder email and "
                "full name. "
                "No account changes were made."
            )
        account = matches[0]
        identity = f"{account.get_username()} ({FOUNDER_EMAIL})"

        already_provisioned = (
            account.is_active and account.is_staff and account.is_superuser
        )
        if already_provisioned:
            self.stdout.write(
                self.style.SUCCESS(
                    f"Verified founder account {identity} is already an "
                    "active Django superuser; no changes were needed."
                )
            )
            return

        if not options["apply"]:
            self.stdout.write(
                f"Dry run: verified founder account {identity}; would enable active staff "
                "superuser access without changing the password or profile."
            )
            self.stdout.write("Run with --apply to make the change.")
            return

        with transaction.atomic():
            locked_matches = list(
                User._default_manager.select_for_update()
                .filter(**{f"{email_field}__iexact": FOUNDER_EMAIL})[:2]
            )
            if len(locked_matches) != 1 or locked_matches[0].pk != account.pk:
                raise CommandError(
                    "The founder email no longer identifies exactly one account. "
                    "No account changes were made."
                )
            account = locked_matches[0]
            verified_email = getattr(account, email_field, "") or ""
            if (
                verified_email.casefold() != FOUNDER_EMAIL.casefold()
                or account.get_full_name().strip() != FOUNDER_NAME
            ):
                raise CommandError(
                    "The founder identity changed before provisioning. "
                    "No account changes were made."
                )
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
                f"Verified founder account {identity} now has active "
                "Django superuser access. Existing password and profile were preserved."
            )
        )
