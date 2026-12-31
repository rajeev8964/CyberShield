from django.shortcuts import redirect
from django_otp.plugins.otp_totp.models import TOTPDevice

from business.models import AdminActivity
from .models import SecurityPolicy


class AdminSessionPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if (
            request.path == "/admin/logout/"
            and request.user.is_authenticated
            and request.user.is_staff
        ):
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="logout",
                object_type="auth.user",
                object_id=str(request.user.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
        if (
            request.path.startswith("/admin/")
            and request.user.is_authenticated
            and request.user.is_staff
        ):
            policy = SecurityPolicy.current()
            request.session.set_expiry(policy.session_timeout_minutes * 60)
            if (
                policy.mfa_required
                and not TOTPDevice.objects.filter(
                    user=request.user,
                    confirmed=True,
                ).exists()
                and request.path not in (
                    "/admin/dashboard/mfa/",
                    "/admin/logout/",
                    "/admin/password_change/",
                )
            ):
                return redirect("dashboard:mfa-enroll")
        return self.get_response(request)
