from django.contrib.auth.tokens import PasswordResetTokenGenerator


class AdminRecoveryEmailTokenGenerator(PasswordResetTokenGenerator):
    key_salt = "admin_security.tokens.AdminRecoveryEmailTokenGenerator"

    def _make_hash_value(self, user, timestamp):
        value = super()._make_hash_value(user, timestamp)
        recovery_email = getattr(user, "admin_recovery_email", None)
        if recovery_email is None:
            return value
        verified_at = (
            recovery_email.verified_at.isoformat()
            if recovery_email.verified_at
            else ""
        )
        return f"{value}{recovery_email.email}{verified_at}"


admin_recovery_email_token_generator = AdminRecoveryEmailTokenGenerator()
