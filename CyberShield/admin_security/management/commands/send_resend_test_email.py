from smtplib import SMTPException

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.mail import EmailMultiAlternatives
from django.core.management.base import BaseCommand, CommandError
from django.core.validators import validate_email

from admin_security.email_backend import EmailDeliveryError


class Command(BaseCommand):
    help = "Send a non-sensitive delivery test through the configured Resend backend."

    def add_arguments(self, parser):
        parser.add_argument("--to", required=True, help="Test recipient email address.")

    def handle(self, *args, **options):
        recipient = options["to"].strip()
        try:
            validate_email(recipient)
        except ValidationError as exc:
            raise CommandError("Provide a valid test recipient email address.") from exc

        if settings.EMAIL_BACKEND != "admin_security.email_backend.ResendEmailBackend":
            raise CommandError("Set EMAIL_BACKEND to the configured Resend backend.")
        if not settings.RESEND_API_KEY.strip():
            raise CommandError("RESEND_API_KEY is not configured.")
        if not settings.EMAIL_SENDER_CONFIGURED or not settings.DEFAULT_FROM_EMAIL.strip():
            raise CommandError("DEFAULT_FROM_EMAIL is not configured.")

        message = EmailMultiAlternatives(
            "Cyber Shield email delivery test",
            "This is a non-sensitive Cyber Shield email delivery test.",
            settings.DEFAULT_FROM_EMAIL,
            [recipient],
        )
        message.attach_alternative(
            "<p>This is a non-sensitive Cyber Shield email delivery test.</p>",
            "text/html",
        )
        try:
            delivered = message.send(fail_silently=False)
        except (
            EmailDeliveryError,
            ImproperlyConfigured,
            OSError,
            SMTPException,
        ) as exc:
            raise CommandError(
                f"Test email delivery failed ({type(exc).__name__})."
            ) from None
        if delivered != 1:
            raise CommandError("Resend did not accept the test email.")

        self.stdout.write(
            self.style.SUCCESS(
                "Resend accepted the test email. Confirm receipt in the recipient inbox."
            )
        )
