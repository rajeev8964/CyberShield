from smtplib import SMTPException
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.core.mail import EmailMultiAlternatives
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from admin_security.email_backend import EmailDeliveryError
from admin_security.founder_identity import FOUNDER_EMAIL, FOUNDER_NAME
from admin_security.models import AdminRecoveryEmail
from admin_security.tokens import admin_recovery_email_token_generator
from admin_security.views import email_delivery_state


class Command(BaseCommand):
    help = "Send a one-time email ownership verification link to the configured founder."

    def add_arguments(self, parser):
        parser.add_argument(
            "--base-url",
            required=True,
            help="Public HTTPS origin used to construct the verification link.",
        )

    def handle(self, *args, **options):
        base_url = options["base_url"].rstrip("/")
        parsed_url = urlsplit(base_url)
        hostname = parsed_url.hostname or ""
        if (
            parsed_url.scheme != "https"
            or not parsed_url.netloc
            or parsed_url.username
            or parsed_url.password
            or parsed_url.query
            or parsed_url.fragment
            or parsed_url.path not in ("", "/")
            or not hostname
            or hostname.lower()
            not in {host.lower() for host in settings.ALLOWED_HOSTS}
        ):
            raise CommandError(
                "--base-url must be an HTTPS origin matching a configured allowed host."
            )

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
            or not matches[0].is_active
            or not matches[0].is_staff
            or not matches[0].is_superuser
        ):
            raise CommandError(
                "Exactly one active Super Admin must match the configured founder "
                "email and full name. No email was sent."
            )
        account = matches[0]

        if settings.PASSWORD_RESET_TIMEOUT != 900:
            raise CommandError("Password reset expiry must be configured for 15 minutes.")
        if email_delivery_state() != "configured":
            raise CommandError("A real email provider is not configured; no email was sent.")

        with transaction.atomic():
            locked_matches = list(
                User._default_manager.select_for_update()
                .filter(**{f"{email_field}__iexact": FOUNDER_EMAIL})[:2]
            )
            if (
                len(locked_matches) != 1
                or locked_matches[0].pk != account.pk
                or locked_matches[0].get_full_name().strip() != FOUNDER_NAME
                or not locked_matches[0].is_active
                or not locked_matches[0].is_staff
                or not locked_matches[0].is_superuser
            ):
                raise CommandError(
                    "The founder identity changed before verification. No email was sent."
                )
            account = locked_matches[0]
            recovery_email, created = AdminRecoveryEmail.objects.get_or_create(
                user=account,
                defaults={"email": getattr(account, email_field)},
            )
            if not created and recovery_email.email.casefold() != getattr(
                account, email_field
            ).casefold():
                recovery_email.email = getattr(account, email_field)
                recovery_email.verified_at = None
                recovery_email.save(update_fields=["email", "verified_at"])
            if recovery_email.is_verified_for(account):
                self.stdout.write(
                    self.style.SUCCESS(
                        "The founder recovery email is already verified; no message sent."
                    )
                )
                return

            uid = urlsafe_base64_encode(force_bytes(account.pk))
            token = admin_recovery_email_token_generator.make_token(account)
            verify_path = reverse(
                "admin_recovery_email_verify",
                kwargs={"uidb64": uid, "token": token},
            )
            verification_url = f"{base_url}{verify_path}"
            timeout_minutes = max(
                1, (settings.PASSWORD_RESET_TIMEOUT + 59) // 60
            )
            context = {
                "verification_url": verification_url,
                "timeout_minutes": timeout_minutes,
                "support_email": settings.DEFAULT_FROM_EMAIL,
            }
            subject = "Verify Cyber Shield admin recovery email"
            text_body = render_to_string(
                "registration/admin_recovery_verification_email.txt",
                context,
            )
            html_body = render_to_string(
                "registration/admin_recovery_verification_email.html",
                context,
            )
            message = EmailMultiAlternatives(
                subject,
                text_body,
                settings.DEFAULT_FROM_EMAIL,
                [recovery_email.email],
            )
            message.attach_alternative(html_body, "text/html")

        try:
            delivered = message.send(fail_silently=False)
        except (
            EmailDeliveryError,
            ImproperlyConfigured,
            OSError,
            SMTPException,
        ) as exc:
            raise CommandError(
                f"Recovery verification email delivery failed ({type(exc).__name__})."
            ) from None
        if delivered != 1:
            raise CommandError("Recovery verification email was not accepted for delivery.")

        self.stdout.write(
            self.style.SUCCESS(
                "Recovery verification email was accepted by the configured email backend. "
                "The address remains unverified until the link is confirmed."
            )
        )
