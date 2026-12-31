from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from business.models import AdminActivity
from admin_security.models import SecurityPolicy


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
        parser.add_argument(
            "--require-mfa",
            action="store_true",
            help="Require staff authenticator enrollment after the account change.",
        )

    def handle(self, *args, **options):
        User = get_user_model()
        email_field = User.get_email_field_name()
        username_field = User.USERNAME_FIELD
        account = User._default_manager.filter(
            **{
                f"{username_field}__iexact": FOUNDER_USERNAME,
                f"{email_field}__iexact": FOUNDER_EMAIL,
            }
        ).first()

        if (
            account is None
            or account.get_full_name().strip() != FOUNDER_NAME
        ):
            raise CommandError(
                "The founder username, email, and full name did not all verify. "
                "No account changes were made."
            )

        if not options["apply"]:
            mfa_message = (
                " and require staff authenticator enrollment"
                if options["require_mfa"]
                else ""
            )
            self.stdout.write(
                f"Dry run: verified {FOUNDER_USERNAME}; would enable active staff "
                "superuser access"
                f"{mfa_message} without changing the password or profile."
            )
            self.stdout.write("Run with --apply to make the change.")
            return

        with transaction.atomic():
            account = User._default_manager.select_for_update().get(pk=account.pk)
            password_hash = account.password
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
            if options["require_mfa"]:
                policy = SecurityPolicy.current()
                policy.mfa_required = True
                policy.updated_by = account
                policy.save()
                AdminActivity.objects.create(
                    user=account.get_username(),
                    action="security_policy_changed",
                    object_type="admin_security.securitypolicy",
                    object_id="1",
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
