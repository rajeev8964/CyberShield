from django.core.exceptions import ValidationError
from django.utils.translation import gettext_lazy as _

from .models import SecurityPolicy


class PasswordComplexityValidator:
    def validate(self, password, user=None):
        min_length = SecurityPolicy.current().password_min_length
        errors = []
        if len(password) < min_length:
            errors.append(
                ValidationError(
                    _("Your password must be at least %(min_length)d characters long."),
                    code="password_too_short",
                    params={"min_length": min_length},
                )
            )
        if not any(character.isupper() for character in password):
            errors.append(
                ValidationError(
                    _("Your password must include an uppercase letter."),
                    code="password_no_uppercase",
                )
            )
        if not any(character.islower() for character in password):
            errors.append(
                ValidationError(
                    _("Your password must include a lowercase letter."),
                    code="password_no_lowercase",
                )
            )
        if not any(character.isdigit() for character in password):
            errors.append(
                ValidationError(
                    _("Your password must include a number."),
                    code="password_no_number",
                )
            )
        if not any(not character.isalnum() for character in password):
            errors.append(
                ValidationError(
                    _("Your password must include a special character."),
                    code="password_no_special",
                )
            )
        if errors:
            raise ValidationError(errors)

    def get_help_text(self):
        min_length = SecurityPolicy.current().password_min_length
        return _(
            "Use at least %(min_length)d characters, including uppercase and lowercase "
            "letters, a number, and a special character."
        ) % {"min_length": min_length}
