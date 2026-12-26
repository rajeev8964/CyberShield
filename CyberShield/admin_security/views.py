import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.views import PasswordResetDoneView, PasswordResetView
from django.db import transaction
from django.http import HttpResponseRedirect
from django.utils import timezone

from .models import AdminLoginThrottle


MAX_RESET_REQUESTS = 5
RESET_WINDOW = timedelta(minutes=15)
RESET_LOCKOUT = timedelta(minutes=15)


def email_delivery_state():
    backend = settings.EMAIL_BACKEND.lower()
    if settings.DEBUG and backend.endswith(".console.emailbackend"):
        return "console"

    required_settings = (
        settings.EMAIL_HOST,
        settings.EMAIL_HOST_USER,
        settings.EMAIL_HOST_PASSWORD,
        settings.DEFAULT_FROM_EMAIL,
    )
    if all(value.strip() for value in required_settings):
        return "configured"
    return "pending"


def _reset_throttle_keys(request):
    address = request.META.get("REMOTE_ADDR", "")
    email = request.POST.get("email", "").strip().casefold()
    values = (
        f"password-reset-ip\0{address}",
        f"password-reset-email\0{address}\0{email}",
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
    attempts = []
    with transaction.atomic():
        for key in sorted(_reset_throttle_keys(request)):
            attempt, _ = AdminLoginThrottle.objects.select_for_update().get_or_create(
                key=key,
                defaults={"window_started_at": now},
            )
            attempts.append(attempt)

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
        return super().form_valid(form)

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
        return context
