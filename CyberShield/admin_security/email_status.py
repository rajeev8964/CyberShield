from django.conf import settings


def email_delivery_state():
    backend = settings.EMAIL_BACKEND.lower()
    if backend.endswith(".console.emailbackend"):
        return "pending"

    if backend.endswith(".resendemailbackend"):
        return (
            "configured"
            if (
                settings.RESEND_API_KEY.strip()
                and settings.EMAIL_SENDER_CONFIGURED
                and settings.DEFAULT_FROM_EMAIL.strip()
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
