import logging
from smtplib import SMTPException

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.mail import EmailMultiAlternatives
from django.template.loader import render_to_string
from django.utils import timezone

from .email_backend import EmailDeliveryError
from .email_status import email_delivery_state


logger = logging.getLogger(__name__)


class PasswordNotificationError(RuntimeError):
    pass


def send_admin_password_change_notification(user):
    recovery_email = getattr(user, "admin_recovery_email", None)
    if not recovery_email or not recovery_email.is_verified_for(user):
        raise PasswordNotificationError(
            "No verified recovery email is available for notification."
        )
    if email_delivery_state() != "configured":
        raise PasswordNotificationError(
            "Email delivery is not configured; no notification was sent."
        )

    context = {
        "changed_at": timezone.localtime(),
        "support_email": settings.DEFAULT_FROM_EMAIL,
    }
    subject = "Cyber Shield administrator password updated"
    text_body = render_to_string(
        "registration/password_change_notification_email.txt",
        context,
    )
    html_body = render_to_string(
        "registration/password_change_notification_email.html",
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
        logger.error(
            "Admin password-change notification delivery failed (%s).",
            type(exc).__name__,
        )
        raise PasswordNotificationError(
            "The email provider could not confirm notification acceptance; the password was updated."
        ) from None
    if delivered != 1:
        logger.error("Admin password-change notification was not accepted for delivery.")
        raise PasswordNotificationError(
            "The email provider did not accept the notification; the password was updated."
        )
