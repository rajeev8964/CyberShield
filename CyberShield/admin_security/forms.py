import logging
import hashlib
import hmac
from datetime import timedelta
from smtplib import SMTPException

from django import forms
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.auth.forms import AuthenticationForm, PasswordResetForm, SetPasswordForm
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.mail import EmailMultiAlternatives
from django.db import transaction
from django.template import loader
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django_otp.plugins.otp_totp.models import TOTPDevice

from business.models import AdminActivity
from .email_backend import EmailDeliveryError
from .models import AdminLoginThrottle, SecurityPolicy


logger = logging.getLogger(__name__)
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
        self.fields["otp_token"] = forms.CharField(
            required=False,
            label="Authenticator code",
            max_length=6,
            widget=forms.TextInput(
                attrs={
                    "autocomplete": "one-time-code",
                    "inputmode": "numeric",
                    "placeholder": "6-digit code (if enrolled)",
                    "class": "auth-input",
                }
            ),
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
        devices = TOTPDevice.objects.filter(user=self.user_cache, confirmed=True)
        if devices.exists():
            token = self.cleaned_data.get("otp_token", "")
            if not token or not any(device.verify_token(token) for device in devices):
                _record_login_event(self.request, username, False)
                raise ValidationError(
                    "Enter a valid authenticator code.",
                    code="invalid_mfa_token",
                )
        _clear_login_limit(self.request, username)
        _record_login_event(self.request, username, True, self.user_cache)
        return self.cleaned_data


class PasswordResetDeliveryError(RuntimeError):
    pass


class AdminPasswordResetForm(PasswordResetForm):
    def get_users(self, email):
        return (
            user for user in super().get_users(email)
            if user.is_staff
        )

    def send_mail(
        self,
        subject_template_name,
        email_template_name,
        context,
        from_email,
        to_email,
        html_email_template_name=None,
    ):
        subject = loader.render_to_string(subject_template_name, context)
        subject = "".join(subject.splitlines())
        body = loader.render_to_string(email_template_name, context)
        message = EmailMultiAlternatives(subject, body, from_email, [to_email])
        if html_email_template_name is not None:
            html_body = loader.render_to_string(html_email_template_name, context)
            message.attach_alternative(html_body, "text/html")

        try:
            delivered = message.send(fail_silently=False)
        except (EmailDeliveryError, ImproperlyConfigured, OSError, SMTPException) as exc:
            logger.error(
                "Admin password reset email delivery failed (%s).",
                type(exc).__name__,
            )
            raise PasswordResetDeliveryError(
                "Admin password reset email delivery failed."
            ) from None
        if delivered != 1:
            logger.error("Admin password reset email backend did not accept the message.")
            raise PasswordResetDeliveryError(
                "Admin password reset email delivery failed."
            )
        return delivered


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
        if password and self.user.check_password(password):
            self.add_error(
                "new_password2",
                ValidationError(
                    "Choose a password different from your current password."
                ),
            )
        return cleaned_data
