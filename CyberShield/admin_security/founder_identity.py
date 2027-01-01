FOUNDER_EMAIL = "rriscrazy@gmail.com"
FOUNDER_NAME = "Rajeev Rathour"
FOUNDER_USERNAME = "rrisrazy@gmail.com"


def is_authorized_recovery_user(user):
    from django.conf import settings
    from django.contrib.auth import get_user_model

    address = settings.ADMIN_RECOVERY_EMAIL.strip()
    username = settings.ADMIN_RECOVERY_USERNAME.strip()
    if not address or not username:
        return False

    email_field = get_user_model().get_email_field_name()
    username_matches = user.get_username() == username
    canonical_username_alias = username.casefold() == address.casefold()
    if (
        not user.is_active
        or not user.is_staff
        or not user.is_superuser
        or not user.has_usable_password()
    ):
        return False

    if username_matches:
        return True
    if not canonical_username_alias:
        return False

    matches = list(
        get_user_model()._default_manager.filter(
            **{f"{email_field}__iexact": address}
        )[:2]
    )
    return len(matches) == 1 and matches[0].pk == user.pk
