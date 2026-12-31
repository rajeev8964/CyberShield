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
        return self.get_response(request)
