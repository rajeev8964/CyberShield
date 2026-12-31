import hashlib
import hmac
from datetime import timedelta

from django import forms
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.forms import (
    AuthenticationForm,
    PasswordChangeForm,
    SetPasswordForm,
)
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.crypto import salted_hmac

from business.models import AdminActivity
from .models import AdminLoginThrottle, SecurityPolicy


LOGIN_WINDOW = timedelta(minutes=15)


def _login_key(value):
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _login_attempts(request, username):
    address = request.META.get("REMOTE_ADDR", "")
    normalized_username = username.strip().casefold()
    return (
        _login_key(f"admin-login-ip\0{address}"),
        _login_key(f"admin-login-user\0{normalized_username}"),
    )


def _consume_login_limit(request, username):
    now = timezone.now()
    keys = _login_attempts(request, username)
    policy = SecurityPolicy.current()
    with transaction.atomic():
        attempts = [
            AdminLoginThrottle.objects.select_for_update().filter(key=key).first()
            for key in keys
        ]
        retry_after = max(
            (
                int((attempt.locked_until - now).total_seconds())
                for attempt in attempts
                if attempt and attempt.locked_until and attempt.locked_until > now
            ),
            default=0,
        )
        if retry_after:
            return retry_after

        for key, attempt in zip(keys, attempts):
            if attempt is None:
                attempt = AdminLoginThrottle(
                    key=key,
                    window_started_at=now,
                )
            elif now - attempt.window_started_at >= LOGIN_WINDOW:
                attempt.failures = 0
                attempt.window_started_at = now
                attempt.locked_until = None
            attempt.failures += 1
            attempt.locked_until = (
                now + timedelta(minutes=policy.login_lockout_minutes)
                if attempt.failures >= policy.max_failed_login_attempts
                else None
            )
            if attempt._state.adding:
                attempt.save()
            else:
                attempt.save(
                    update_fields=["failures", "window_started_at", "locked_until"]
                )
    return 0


def _clear_login_limit(request, username):
    keys = _login_attempts(request, username)
    AdminLoginThrottle.objects.filter(key__in=keys).delete()


def _record_login_event(request, username, success, account=None):
    AdminActivity.objects.create(
        user=account.get_username() if account else "anonymous",
        action="login_success" if success else "login_failed",
        object_type="admin.login",
        object_id=(
            ""
            if success
            else salted_hmac("admin-login-audit", username).hexdigest()[:20]
        ),
        ip_address=request.META.get("REMOTE_ADDR") or None,
    )


class AdminAuthenticationForm(AuthenticationForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["username"].label = "Username or email"
        self.fields["username"].widget.attrs.update(
            {
                "autocomplete": "username",
                "placeholder": "Username or email",
                "class": "auth-input",
            }
        )
        self.fields["password"].widget.attrs.update(
            {
                "autocomplete": "current-password",
                "placeholder": "Password",
                "class": "auth-input",
            }
        )
    def clean(self):
        username = self.cleaned_data.get("username")
        password = self.cleaned_data.get("password")
        if not username or not password:
            return super().clean()

        retry_after = _consume_login_limit(self.request, username)
        if retry_after:
            _record_login_event(self.request, username, False)
            raise ValidationError(
                "Too many failed login attempts. Please try again later.",
                code="login_throttled",
            )

        login_username = username
        if "@" in username:
            user_model = get_user_model()
            email_match = user_model._default_manager.filter(
                email__iexact=username
            ).values_list(user_model.USERNAME_FIELD, flat=True).first()
            if email_match:
                login_username = email_match

        self.user_cache = authenticate(
            self.request,
            username=login_username,
            password=password,
        )
        if self.user_cache is None:
            _record_login_event(self.request, username, False)
            raise ValidationError(
                self.error_messages["invalid_login"],
                code="invalid_login",
                params={"username": self.username_field.verbose_name},
            )
        self.confirm_login_allowed(self.user_cache)
        _clear_login_limit(self.request, username)
        _record_login_event(self.request, username, True, self.user_cache)
        return self.cleaned_data


class AdminSetPasswordForm(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["new_password1"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "auth-input",
            }
        )
        self.fields["new_password2"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "auth-input",
            }
        )

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("new_password1")
        if password and len(password) < 12:
            self.add_error(
                "new_password2",
                ValidationError("Choose a password with at least 12 characters."),
            )
        if password and self.user.check_password(password):
            self.add_error(
                "new_password2",
                ValidationError(
                    "Choose a password different from your current password."
                ),
            )
        return cleaned_data


class AdminRecoveryOtpForm(forms.Form):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for index in range(1, 7):
            self.fields[f"digit{index}"] = forms.RegexField(
                regex=r"^[0-9]$",
                max_length=1,
                strip=False,
                widget=forms.TextInput(
                    attrs={
                        "inputmode": "numeric",
                        "maxlength": "1",
                        "pattern": "[0-9]",
                        "autocomplete": (
                            "one-time-code" if index == 1 else "off"
                        ),
                        "class": "otp-digit",
                    }
                ),
                error_messages={"invalid": "Enter a valid six-digit code."},
            )

    def clean(self):
        cleaned_data = super().clean()
        digits = [cleaned_data.get(f"digit{index}") for index in range(1, 7)]
        if all(digits):
            cleaned_data["otp"] = "".join(digits)
        return cleaned_data


class AdminPasswordChangeForm(PasswordChangeForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["old_password"].label = "Current password"
        self.fields["new_password1"].label = "New password"
        self.fields["new_password2"].label = "Confirm new password"
        self.fields["old_password"].widget.attrs.update(
            {
                "autocomplete": "current-password",
                "class": "password-input",
            }
        )
        self.fields["new_password1"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "password-input",
                "minlength": "12",
            }
        )
        self.fields["new_password2"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "password-input",
                "minlength": "12",
            }
        )

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("new_password2")
        if password and len(password) < 12:
            self.add_error(
                "new_password2",
                ValidationError("Choose a password with at least 12 characters."),
            )
        return cleaned_data
