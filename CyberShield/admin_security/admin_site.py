import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib.admin import AdminSite
from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone

from .models import AdminLoginThrottle


MAX_FAILURES = 5
WINDOW = timedelta(minutes=15)
LOCKOUT = timedelta(minutes=15)


def _throttle_key(request):
    username = request.POST.get("username", "").strip().casefold()
    address = request.META.get("REMOTE_ADDR", "")
    value = f"{address}\0{username}".encode("utf-8")
    return hmac.new(settings.SECRET_KEY.encode("utf-8"), value, hashlib.sha256).hexdigest()


class CyberShieldAdminSite(AdminSite):
    site_header = "Cyber Shield administration"
    site_title = "Cyber Shield admin"
    index_title = "Admin Dashboard"

    def login(self, request, extra_context=None):
        if request.method != "POST":
            return super().login(request, extra_context)

        key = _throttle_key(request)
        now = timezone.now()
        attempt = AdminLoginThrottle.objects.filter(key=key).first()
        if attempt and attempt.locked_until and attempt.locked_until > now:
            seconds = max(1, int((attempt.locked_until - now).total_seconds()))
            return HttpResponse(
                "Too many unsuccessful login attempts. Please try again later.",
                status=429,
                headers={"Retry-After": str(seconds)},
            )

        response = super().login(request, extra_context)
        if response.status_code == 200:
            with transaction.atomic():
                attempt, _ = AdminLoginThrottle.objects.select_for_update().get_or_create(
                    key=key,
                    defaults={"window_started_at": now},
                )
                if now - attempt.window_started_at >= WINDOW:
                    attempt.failures = 0
                    attempt.window_started_at = now
                attempt.failures += 1
                attempt.locked_until = now + LOCKOUT if attempt.failures >= MAX_FAILURES else None
                attempt.save(update_fields=["failures", "window_started_at", "locked_until"])
        elif response.status_code in (301, 302):
            AdminLoginThrottle.objects.filter(key=key).delete()
        return response
