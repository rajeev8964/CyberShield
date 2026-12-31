import binascii

from django.contrib.auth import get_user_model
from django.db import transaction
from django.shortcuts import render
from django.utils import timezone
from django.utils.encoding import force_str
from django.utils.http import urlsafe_base64_decode
from django.views import View

from business.models import AdminActivity

from .models import AdminRecoveryEmail
from .tokens import admin_recovery_email_token_generator


class AdminRecoveryEmailVerificationView(View):
    template_name = "registration/admin_recovery_email_verify.html"

    def dispatch(self, request, *args, **kwargs):
        response = super().dispatch(request, *args, **kwargs)
        response["Cache-Control"] = "no-store"
        response["Referrer-Policy"] = "no-referrer"
        return response

    def _account_and_profile(self, uidb64, token):
        User = get_user_model()
        try:
            uid = force_str(urlsafe_base64_decode(uidb64))
            user = User._default_manager.get(pk=uid)
            profile = AdminRecoveryEmail.objects.get(user=user)
        except (
            User.DoesNotExist,
            AdminRecoveryEmail.DoesNotExist,
            TypeError,
            ValueError,
            OverflowError,
            binascii.Error,
        ):
            return None, None, "invalid"
        user_email = getattr(user, User.get_email_field_name(), "") or ""

        if (
            not user.is_active
            or not user.is_staff
            or not user.is_superuser
            or not profile.email
            or profile.email.casefold() != user_email.casefold()
        ):
            return None, None, "invalid"
        if profile.is_verified_for(user):
            return user, profile, "verified"
        if not admin_recovery_email_token_generator.check_token(user, token):
            return None, None, "invalid"
        return user, profile, "ready"

    def get(self, request, uidb64, token):
        _, _, state = self._account_and_profile(uidb64, token)
        return render(
            request,
            self.template_name,
            {"state": state},
            status=400 if state == "invalid" else 200,
        )

    def post(self, request, uidb64, token):
        user, profile, state = self._account_and_profile(uidb64, token)
        if state == "ready":
            with transaction.atomic():
                User = get_user_model()
                user = User._default_manager.select_for_update().get(pk=user.pk)
                profile = AdminRecoveryEmail.objects.select_for_update().get(user=user)
                user_email = getattr(user, User.get_email_field_name(), "") or ""
                if (
                    not user.is_active
                    or not user.is_staff
                    or not user.is_superuser
                    or not profile.email
                    or profile.email.casefold() != user_email.casefold()
                    or not admin_recovery_email_token_generator.check_token(user, token)
                ):
                    state = "invalid"
                else:
                    profile.verified_at = timezone.now()
                    profile.save(update_fields=["verified_at"])
                    AdminActivity.objects.create(
                        user=user.get_username(),
                        action="recovery_email_verified",
                        object_type="auth.user",
                        object_id=str(user.pk),
                        ip_address=request.META.get("REMOTE_ADDR") or None,
                    )
                    state = "verified"
        return render(
            request,
            self.template_name,
            {"state": state},
            status=400 if state == "invalid" else 200,
        )
