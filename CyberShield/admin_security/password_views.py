import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth import logout
from django.contrib.auth.views import PasswordChangeView
from django.db import transaction
from django.http import HttpResponseRedirect
from django.shortcuts import redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator

from business.models import AdminActivity

from .forms import AdminPasswordChangeForm
from .models import AdminLoginThrottle, SecurityPolicy
from .notifications import PasswordNotificationError, send_admin_password_change_notification


PASSWORD_CHANGE_WINDOW = timedelta(minutes=15)


def _password_change_throttle_keys(request):
    values = (
        f"password-change-ip\0{request.META.get('REMOTE_ADDR', '')}",
        f"password-change-user\0{request.user.pk}",
    )
    return tuple(
        hmac.new(
            settings.SECRET_KEY.encode("utf-8"),
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        for value in values
    )


def _password_change_retry_after(request):
    now = timezone.now()
    attempts = AdminLoginThrottle.objects.filter(
        key__in=_password_change_throttle_keys(request)
    )
    return max(
        (
            max(1, int((attempt.locked_until - now).total_seconds()))
            for attempt in attempts
            if attempt.locked_until and attempt.locked_until > now
        ),
        default=0,
    )


def _record_password_change_failure(request):
    now = timezone.now()
    policy = SecurityPolicy.current()
    with transaction.atomic():
        for key in _password_change_throttle_keys(request):
            attempt, _ = AdminLoginThrottle.objects.select_for_update().get_or_create(
                key=key,
                defaults={"window_started_at": now},
            )
            if now - attempt.window_started_at >= PASSWORD_CHANGE_WINDOW:
                attempt.failures = 0
                attempt.window_started_at = now
                attempt.locked_until = None
            attempt.failures += 1
            if attempt.failures >= policy.max_failed_login_attempts:
                attempt.locked_until = now + timedelta(
                    minutes=policy.login_lockout_minutes
                )
            attempt.save(
                update_fields=["failures", "window_started_at", "locked_until"]
            )


@method_decorator(
    staff_member_required(login_url=settings.LOGIN_URL),
    name="dispatch",
)
class AdminPasswordChangeView(PasswordChangeView):
    form_class = AdminPasswordChangeForm
    template_name = "admin_dashboard/password_change.html"
    success_url = reverse_lazy("admin_password_change_complete")

    def post(self, request, *args, **kwargs):
        retry_after = _password_change_retry_after(request)
        if retry_after:
            form = self.get_form_class()(request.user, data={})
            form.is_valid()
            form.add_error(
                None,
                "Too many incorrect current-password attempts. Please try again later.",
            )
            return self.render_to_response(
                self.get_context_data(form=form),
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
        return super().post(request, *args, **kwargs)

    def form_invalid(self, form):
        if form.errors.get("old_password"):
            _record_password_change_failure(self.request)
        return super().form_invalid(form)

    def form_valid(self, form):
        with transaction.atomic():
            user = form.save()
            AdminActivity.objects.create(
                user=user.get_username(),
                action="password_change",
                object_type="auth.user",
                object_id=str(user.pk),
                ip_address=self.request.META.get("REMOTE_ADDR") or None,
            )
            AdminLoginThrottle.objects.filter(
                key__in=_password_change_throttle_keys(self.request)
            ).delete()

        logout(self.request)
        try:
            send_admin_password_change_notification(user)
        except PasswordNotificationError as exc:
            messages.warning(self.request, str(exc))
        else:
            messages.success(
                self.request,
                "Password updated. The configured provider accepted a security notification for your verified recovery email.",
            )
        self.request.session["admin_password_change_complete"] = True
        return HttpResponseRedirect(self.get_success_url())

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        recovery_email = getattr(self.request.user, "admin_recovery_email", None)
        recovery_email_verified = bool(
            recovery_email and recovery_email.is_verified_for(self.request.user)
        )
        context.update(
            {
                "section_title": "Change Password",
                "min_password_length": max(
                    12, SecurityPolicy.current().password_min_length
                ),
                "recovery_email": (
                    recovery_email.email if recovery_email_verified else ""
                ),
                "recovery_email_verified": recovery_email_verified,
            }
        )
        return context


def password_change_complete(request):
    if not request.session.pop("admin_password_change_complete", False):
        return redirect("admin:login")
    return render(request, "registration/password_change_complete.html")
