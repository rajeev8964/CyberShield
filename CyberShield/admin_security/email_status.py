from email.utils import parseaddr

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email


def resend_api_key_is_configured():
    key = settings.RESEND_API_KEY
    return bool(
        key
        and key.isascii()
        and all(
            character.isprintable() and not character.isspace()
            for character in key
        )
    )


def _resend_sender_is_ready():
    sender = parseaddr(settings.DEFAULT_FROM_EMAIL)[1]
    try:
        validate_email(sender)
    except ValidationError:
        return False

    domain = sender.rsplit("@", 1)[1].casefold()
    if domain == "resend.dev" or domain.endswith(".resend.dev"):
        authorized_test_recipient = getattr(
            settings, "RESEND_TEST_RECIPIENT", ""
        ).strip()
        recovery_recipient = settings.ADMIN_RECOVERY_EMAIL.strip()
        return bool(
            authorized_test_recipient
            and recovery_recipient
            and authorized_test_recipient.casefold()
            == recovery_recipient.casefold()
        )
    return True


def email_delivery_state():
    backend = settings.EMAIL_BACKEND.lower()
    if backend.endswith(".console.emailbackend"):
        return "pending"

    if backend.endswith(".resendemailbackend"):
        return (
            "configured"
            if (
                resend_api_key_is_configured()
                and settings.EMAIL_SENDER_CONFIGURED
                and settings.DEFAULT_FROM_EMAIL.strip()
                and _resend_sender_is_ready()
            )
            else "pending"
        )

    if backend.endswith(".smtp.emailbackend"):
        required_settings = (
            settings.EMAIL_HOST,
            settings.EMAIL_HOST_USER,
            settings.EMAIL_HOST_PASSWORD,
        )
        return (
            "configured"
            if all(value.strip() for value in required_settings)
            and settings.EMAIL_SENDER_CONFIGURED
            and settings.DEFAULT_FROM_EMAIL.strip()
            else "pending"
        )

    if (
        backend.endswith(".dummy.emailbackend")
        or not settings.EMAIL_CUSTOM_BACKEND_CONFIGURED
        or not settings.EMAIL_SENDER_CONFIGURED
        or not settings.DEFAULT_FROM_EMAIL.strip()
    ):
        return "pending"
    return "configured"


def email_delivery_diagnostic():
    backend = settings.EMAIL_BACKEND.lower()
    if backend.endswith(".resendemailbackend"):
        if not resend_api_key_is_configured():
            return "resend_api_key_missing_or_invalid"
        if not settings.EMAIL_SENDER_CONFIGURED or not settings.DEFAULT_FROM_EMAIL.strip():
            return "email_sender_missing"
        if not _resend_sender_is_ready():
            return "resend_sender_or_test_recipient_not_ready"
        return "ready"

    if email_delivery_state() == "configured":
        return "ready"
    return "email_provider_not_configured"
