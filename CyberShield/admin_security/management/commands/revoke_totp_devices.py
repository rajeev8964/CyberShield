from django.core.management.base import BaseCommand
from django.db import transaction
from django_otp.plugins.otp_totp.models import TOTPDevice

from business.models import AdminActivity


class Command(BaseCommand):
    help = "Revoke stored authenticator enrollments without changing user accounts."

    def add_arguments(self, parser):
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Delete all stored TOTP enrollment records; otherwise perform a dry run.",
        )

    def handle(self, *args, **options):
        if not options["apply"]:
            count = TOTPDevice.objects.count()
            self.stdout.write(
                f"Dry run: found {count} authenticator enrollment(s). "
                "No enrollment secrets were displayed or changed."
            )
            self.stdout.write("Run with --apply to revoke these enrollments.")
            return

        with transaction.atomic():
            count = TOTPDevice.objects.count()
            if count:
                TOTPDevice.objects.all().delete()
                AdminActivity.objects.create(
                    user="system",
                    action="totp_devices_revoked",
                    object_type=TOTPDevice._meta.label,
                    object_id=str(count),
                )

        self.stdout.write(
            self.style.SUCCESS(
                f"Revoked {count} authenticator enrollment(s). "
                "User accounts and passwords were not changed."
            )
        )
