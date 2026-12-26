from getpass import getpass

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, transaction


OWNER_EMAIL = "rathorrajeev089@gmail.com"


class Command(BaseCommand):
    help = "Create the Cyber Shield owner superuser with an interactively entered password."

    def handle(self, *args, **options):
        user_model = get_user_model()
        email_field = user_model.get_email_field_name()
        username_field = user_model.USERNAME_FIELD
        lookup = {email_field: OWNER_EMAIL}
        existing = user_model._default_manager.filter(**lookup).first()
        if existing:
            if existing.is_superuser and existing.is_staff:
                self.stdout.write(self.style.SUCCESS("The owner administrator already exists."))
                return
            raise CommandError(
                "An account already uses the owner email but is not an administrator. "
                "Resolve it through the existing trusted account recovery process."
            )

        password = getpass("Set the initial owner password: ")
        confirmation = getpass("Confirm the owner password: ")
        if not password or password != confirmation:
            raise CommandError("The password is empty or the confirmation does not match.")

        user_data = {username_field: OWNER_EMAIL, email_field: OWNER_EMAIL}
        candidate = user_model(**user_data)
        try:
            validate_password(password, user=candidate)
        except ValidationError as exc:
            raise CommandError(str(exc)) from exc

        try:
            with transaction.atomic():
                user_model._default_manager.create_superuser(password=password, **user_data)
        except IntegrityError as exc:
            raise CommandError(f"Unable to create the owner administrator: {exc}") from exc
        self.stdout.write(self.style.SUCCESS(f"Owner administrator created for {OWNER_EMAIL}."))
