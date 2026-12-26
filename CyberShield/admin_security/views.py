import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.views import (
    PasswordResetConfirmView,
    PasswordResetDoneView,
    PasswordResetView,
)
from django.db import transaction
from django.db.models import Q
from django.http import HttpResponseRedirect
from django.utils import timezone

from business.models import AdminActivity

from .forms import PasswordResetDeliveryError
from .models import AdminLoginThrottle


MAX_RESET_REQUESTS = 5
RESET_WINDOW = timedelta(minutes=15)
RESET_LOCKOUT = timedelta(minutes=15)


def email_delivery_state():
    backend = settings.EMAIL_BACKEND.lower()
    if backend.endswith(".console.emailbackend"):
        return "console" if settings.DEBUG else "pending"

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


def _reset_throttle_keys(request):
    address = request.META.get("REMOTE_ADDR", "")
    email = request.POST.get("email", "").strip().casefold()
    values = (
        f"password-reset-ip\0{address}",
        f"password-reset-email\0{email}",
    )
    return [
        hmac.new(
            settings.SECRET_KEY.encode("utf-8"),
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        for value in values
    ]


def _consume_reset_limits(request):
    now = timezone.now()
    ip_key, email_key = _reset_throttle_keys(request)
    with transaction.atomic():
        AdminLoginThrottle.objects.filter(
            window_started_at__lt=now - RESET_WINDOW,
        ).filter(
            Q(locked_until__isnull=True) | Q(locked_until__lte=now)
        ).delete()
        ip_attempt = AdminLoginThrottle.objects.select_for_update().filter(key=ip_key).first()
        if ip_attempt and ip_attempt.locked_until and ip_attempt.locked_until > now:
            return max(1, int((ip_attempt.locked_until - now).total_seconds()))
        email_attempt = (
            AdminLoginThrottle.objects.select_for_update().filter(key=email_key).first()
        )
        if email_attempt and email_attempt.locked_until and email_attempt.locked_until > now:
            return max(1, int((email_attempt.locked_until - now).total_seconds()))
        if ip_attempt is None:
            ip_attempt, _ = AdminLoginThrottle.objects.get_or_create(
                key=ip_key,
                defaults={"window_started_at": now},
            )
        if email_attempt is None:
            email_attempt, _ = AdminLoginThrottle.objects.get_or_create(
                key=email_key,
                defaults={"window_started_at": now},
            )
        attempts = [ip_attempt, email_attempt]
        retry_after = max(
            (
                int((attempt.locked_until - now).total_seconds())
                for attempt in attempts
                if attempt.locked_until and attempt.locked_until > now
            ),
            default=0,
        )
        if retry_after:
            return max(1, retry_after)

        for attempt in attempts:
            if now - attempt.window_started_at >= RESET_WINDOW:
                attempt.failures = 0
                attempt.window_started_at = now
            attempt.failures += 1
            attempt.locked_until = (
                now + RESET_LOCKOUT
                if attempt.failures >= MAX_RESET_REQUESTS
                else None
            )
            attempt.save(
                update_fields=["failures", "window_started_at", "locked_until"]
            )
    return 0


class AdminPasswordResetView(PasswordResetView):
    def dispatch(self, request, *args, **kwargs):
        if request.method == "POST":
            retry_after = _consume_reset_limits(request)
            if retry_after:
                response = self.render_to_response(
                    self.get_context_data(
                        form=self.get_form(),
                        reset_throttled=True,
                        email_delivery_state=email_delivery_state(),
                    ),
                    status=429,
                    headers={"Retry-After": str(retry_after)},
                )
                return response
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        if email_delivery_state() == "pending":
            return HttpResponseRedirect(self.get_success_url())
        try:
            return super().form_valid(form)
        except PasswordResetDeliveryError:
            return HttpResponseRedirect(self.get_success_url())

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.setdefault("email_delivery_state", email_delivery_state())
        context["reset_timeout_minutes"] = max(
            1, (settings.PASSWORD_RESET_TIMEOUT + 59) // 60
        )
        return context


class AdminPasswordResetDoneView(PasswordResetDoneView):
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["email_delivery_state"] = email_delivery_state()
        context["support_email"] = settings.DEFAULT_FROM_EMAIL
        return context


class AdminPasswordResetConfirmView(PasswordResetConfirmView):
    def get_user(self, uidb64):
        user = super().get_user(uidb64)
        if user is None or not user.is_active or not user.is_staff:
            return None
        return user

    def form_valid(self, form):
        user = form.user
        response = super().form_valid(form)
        AdminActivity.objects.create(
            user=user.get_username(),
            action="password_reset",
            ip_address=self.request.META.get("REMOTE_ADDR") or None,
        )
        return response
