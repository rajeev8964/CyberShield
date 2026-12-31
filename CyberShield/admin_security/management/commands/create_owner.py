from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = (
        "Compatibility alias for verified founder provisioning; "
        "this command never creates accounts or changes passwords."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--apply",
            action="store_true",
            help="Apply the privilege change; without this flag, only verify identity.",
        )

    def handle(self, *args, **options):
        call_command(
            "promote_founder_superuser",
            apply=options["apply"],
            stdout=self.stdout,
            stderr=self.stderr,
        )
