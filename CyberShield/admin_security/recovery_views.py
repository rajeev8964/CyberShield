import hashlib
import hmac
import logging
import secrets
import uuid
from datetime import timedelta
from smtplib import SMTPException

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, logout
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.mail import EmailMultiAlternatives
from django.core.validators import validate_email
from django.db import transaction
from django.db.models import Q
from django.shortcuts import redirect, render
from django.template.loader import render_to_string
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from business.models import AdminActivity

from .email_backend import EmailDeliveryError
from .email_status import email_delivery_diagnostic, email_delivery_state
from .forms import AdminRecoveryOtpForm, AdminSetPasswordForm
from .founder_identity import is_authorized_recovery_user
from .models import (
    AdminLoginThrottle,
    AdminPasswordRecoveryChallenge,
    AdminPasswordResetGrant,
    AdminRecoveryEmail,
)
from .notifications import PasswordNotificationError, send_admin_password_change_notification


logger = logging.getLogger(__name__)
CHALLENGE_SESSION_KEY = "admin_password_recovery_challenge"
GRANT_SESSION_KEY = "admin_password_recovery_grant"
SUCCESS_SESSION_KEY = "admin_password_recovery_complete"
RATE_WINDOW = timedelta(minutes=15)
RATE_LOCKOUT = timedelta(minutes=15)
RATE_LIMIT = 5
RECOVERY_DATA_RETENTION = timedelta(days=7)


def _mask_email(email):
    local, separator, domain = email.partition("@")
    if not separator or not local or not domain:
        return "Not configured"
    return f"{local[:2]}***@{domain}"


def _configured_admin():
    address = settings.ADMIN_RECOVERY_EMAIL.strip()
    if not address or not settings.ADMIN_RECOVERY_USERNAME.strip():
        return None
    try:
        validate_email(address)
    except ValidationError:
        return None

    User = get_user_model()
    matches = list(
        User._default_manager.filter(
            **{User.USERNAME_FIELD: settings.ADMIN_RECOVERY_USERNAME.strip()},
            is_active=True,
            is_staff=True,
            is_superuser=True,
        )[:2]
    )
    if len(matches) == 1 and is_authorized_recovery_user(matches[0]):
        return matches[0]

    if (
        settings.ADMIN_RECOVERY_USERNAME.strip().casefold()
        != address.casefold()
    ):
        return None

    email_field = User.get_email_field_name()
    email_matches = list(
        User._default_manager.filter(**{f"{email_field}__iexact": address})[:2]
    )
    if len(email_matches) == 1 and is_authorized_recovery_user(
        email_matches[0]
    ):
        return email_matches[0]
    return None


def _authorized_user(user):
    return is_authorized_recovery_user(user)


def _email_is_ready():
    backend = settings.EMAIL_BACKEND.lower()
    backend_ready = backend.endswith(".resendemailbackend") or settings.DEBUG
    return bool(
        backend_ready
        and email_delivery_state() == "configured"
        and settings.ADMIN_RECOVERY_EMAIL.strip()
        and _hash_secret_ready()
    )


def _hash_secret_ready():
    secret = settings.OTP_HASH_SECRET
    return bool(
        len(secret) >= 32
        and secret.isascii()
        and all(
            character.isprintable() and not character.isspace()
            for character in secret
        )
        and len(set(secret)) >= 16
    )


def _log_recovery_readiness(user):
    failures = []
    if user is None:
        failures.append("admin_identity_missing_or_ambiguous")
    email_status = email_delivery_diagnostic()
    if email_status != "ready":
        failures.append(email_status)
    if not _hash_secret_ready():
        failures.append("otp_hash_secret_missing_or_invalid")
    if failures:
        logger.warning(
            "Admin password recovery is unavailable; checks=%s.",
            ",".join(failures),
        )


def _keyed_digest(message, purpose):
    secret = settings.OTP_HASH_SECRET.encode("utf-8")
    return hmac.new(
        secret,
        f"{purpose}\0{message}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _otp_digest(challenge_id, code):
    return _keyed_digest(f"{challenge_id}\0{code}", "admin-recovery-otp")


def _grant_digest(token):
    return _keyed_digest(token, "admin-recovery-grant")


def _rate_keys(request, user, scope):
    values = (
        f"{scope}-account\0{user.pk}",
        f"{scope}-ip\0{request.META.get('REMOTE_ADDR', '')}",
    )
    return tuple(
        hmac.new(
            settings.SECRET_KEY.encode("utf-8"),
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        for value in values
    )


def _rate_limit_retry_after(request, user, scope):
    now = timezone.now()
    attempts = AdminLoginThrottle.objects.filter(
        key__in=_rate_keys(request, user, scope)
    )
    return max(
        (
            max(1, int((attempt.locked_until - now).total_seconds()))
            for attempt in attempts
            if attempt.locked_until and attempt.locked_until > now
        ),
        default=0,
    )


def _consume_rate_limit(request, user, scope, limit=RATE_LIMIT):
    now = timezone.now()
    with transaction.atomic():
        attempts = []
        retry_after = 0
        for key in _rate_keys(request, user, scope):
            attempt, _ = AdminLoginThrottle.objects.select_for_update().get_or_create(
                key=key,
                defaults={"window_started_at": now},
            )
            if now - attempt.window_started_at >= RATE_WINDOW:
                attempt.failures = 0
                attempt.window_started_at = now
                attempt.locked_until = None
            if attempt.locked_until and attempt.locked_until > now:
                retry_after = max(
                    retry_after,
                    max(1, int((attempt.locked_until - now).total_seconds())),
                )
            attempts.append(attempt)
        if retry_after:
            return retry_after

        for attempt in attempts:
            attempt.failures += 1
            attempt.locked_until = (
                now + RATE_LOCKOUT if attempt.failures >= limit else None
            )
            attempt.save(
                update_fields=["failures", "window_started_at", "locked_until"]
            )
    return 0


def _challenge_from_session(request, user):
    raw_id = request.session.get(CHALLENGE_SESSION_KEY)
    if not raw_id or user is None:
        return None
    try:
        challenge_id = uuid.UUID(str(raw_id))
    except (TypeError, ValueError, AttributeError):
        request.session.pop(CHALLENGE_SESSION_KEY, None)
        return None
    challenge = AdminPasswordRecoveryChallenge.objects.filter(
        pk=challenge_id,
        user=user,
        consumed_at__isnull=True,
        verified_at__isnull=True,
    ).first()
    if challenge and challenge.expires_at <= timezone.now():
        challenge.consumed_at = timezone.now()
        challenge.code_hash = ""
        challenge.save(update_fields=["consumed_at", "code_hash"])
        request.session.pop(CHALLENGE_SESSION_KEY, None)
        return None
    return challenge


def _cleanup_expired_recovery_data(now=None):
    now = now or timezone.now()
    retention_cutoff = now - RECOVERY_DATA_RETENTION
    AdminPasswordRecoveryChallenge.objects.filter(
        verified_at__isnull=True,
        consumed_at__isnull=True,
        expires_at__lte=now,
    ).update(consumed_at=now, code_hash="")

    expired_grants = Q(consumed_at__lt=retention_cutoff) | Q(
        expires_at__lt=retention_cutoff
    )
    expired_challenge_ids = list(
        AdminPasswordResetGrant.objects.filter(expired_grants).values_list(
            "challenge_id",
            flat=True,
        )
    )
    AdminPasswordResetGrant.objects.filter(expired_grants).delete()

    active_challenge_ids = AdminPasswordResetGrant.objects.filter(
        consumed_at__isnull=True,
        expires_at__gt=now,
    ).values_list("challenge_id", flat=True)
    expired_challenges = (
        Q(expires_at__lt=retention_cutoff)
        | Q(consumed_at__lt=retention_cutoff)
        | Q(pk__in=expired_challenge_ids)
    )
    (
        AdminPasswordRecoveryChallenge.objects.filter(expired_challenges)
        .exclude(pk__in=active_challenge_ids)
        .delete()
    )


def _grant_is_valid(grant, user, now=None):
    now = now or timezone.now()
    return bool(
        grant
        and user
        and grant.user_id == user.pk
        and _authorized_user(user)
        and grant.consumed_at is None
        and grant.expires_at > now
        and grant.challenge.user_id == user.pk
        and grant.challenge.verified_at
        and grant.challenge.consumed_at is None
    )


def _grant_from_session(request, user):
    raw_token = request.session.get(GRANT_SESSION_KEY)
    if not raw_token or user is None or not _hash_secret_ready():
        return None
    digest = _grant_digest(raw_token)
    grant = (
        AdminPasswordResetGrant.objects.select_related("challenge", "user")
        .filter(token_hash=digest)
        .first()
    )
    if (
        grant
        and hmac.compare_digest(grant.token_hash, digest)
        and _grant_is_valid(grant, user)
    ):
        return grant
    request.session.pop(GRANT_SESSION_KEY, None)
    return None


def _remaining_seconds(until, now):
    return max(0, int((until - now).total_seconds() + 0.999))


def _render_recovery(request, status=200, stage=None, form=None):
    now = timezone.now()
    user = _configured_admin()
    recovery_configured = bool(user and _email_is_ready())
    if not recovery_configured:
        _log_recovery_readiness(user)
    grant = _grant_from_session(request, user)
    challenge = None
    if grant:
        stage = "password"
    elif stage != "success":
        challenge = _challenge_from_session(request, user)
        stage = "verify" if challenge else "send"

    context = {
        "stage": stage or "send",
        "masked_email": _mask_email(settings.ADMIN_RECOVERY_EMAIL),
        "recovery_configured": recovery_configured,
        "otp_slots": tuple(range(1, 7)),
        "otp_seconds_remaining": (
            _remaining_seconds(challenge.expires_at, now) if challenge else 0
        ),
        "resend_seconds_remaining": (
            _remaining_seconds(challenge.resend_after_at, now) if challenge else 0
        ),
        "min_password_length": 12,
        "form": (
            form or AdminSetPasswordForm(user)
            if stage == "password"
            else form
        ),
    }
    response = render(
        request,
        "registration/password_recovery.html",
        context,
        status=status,
    )
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "same-origin"
    return response


@require_GET
def password_recovery(request):
    _cleanup_expired_recovery_data()
    return _render_recovery(request)


def _invalidate_active_challenges(user, now):
    AdminPasswordResetGrant.objects.filter(
        user=user,
        consumed_at__isnull=True,
    ).update(consumed_at=now)
    AdminPasswordRecoveryChallenge.objects.filter(
        user=user,
        consumed_at__isnull=True,
    ).update(consumed_at=now, code_hash="")


def _verification_message(code):
    minutes = max(1, (settings.OTP_EXPIRY_SECONDS + 59) // 60)
    context = {"otp": code, "expiry_minutes": minutes}
    text = render_to_string(
        "registration/admin_password_recovery_otp_email.txt",
        context,
    )
    html = render_to_string(
        "registration/admin_password_recovery_otp_email.html",
        context,
    )
    message = EmailMultiAlternatives(
        "Cyber Shield \u2013 Admin Password Recovery OTP",
        text,
        settings.DEFAULT_FROM_EMAIL,
        [settings.ADMIN_RECOVERY_EMAIL],
    )
    message.attach_alternative(html, "text/html")
    return message


@require_POST
def send_password_recovery_otp(request):
    _cleanup_expired_recovery_data()
    user = _configured_admin()
    if not user:
        messages.error(
            request,
            "Recovery is temporarily unavailable. Verify the configured administrator account.",
        )
        return redirect("admin_password_recovery")
    if not _email_is_ready():
        messages.error(
            request,
            "Email recovery is not configured. Set ADMIN_RECOVERY_EMAIL, a 32+ character OTP_HASH_SECRET, RESEND_API_KEY, and EMAIL_FROM to an address on a verified Resend domain.",
        )
        return redirect("admin_password_recovery")
    if _grant_from_session(request, user):
        return redirect("admin_password_recovery")

    if _consume_rate_limit(request, user, "otp-send"):
        messages.error(
            request,
            "Too many recovery requests. Please wait before requesting another code.",
        )
        return redirect("admin_password_recovery")

    now = timezone.now()
    User = get_user_model()
    with transaction.atomic():
        locked_user = User._default_manager.select_for_update().get(pk=user.pk)
        if not _authorized_user(locked_user):
            messages.error(
                request,
                "Recovery is temporarily unavailable. Verify the configured administrator account.",
            )
            return redirect("admin_password_recovery")

        active = (
            AdminPasswordRecoveryChallenge.objects.select_for_update()
            .filter(
                user=locked_user,
                consumed_at__isnull=True,
                verified_at__isnull=True,
                expires_at__gt=now,
            )
            .first()
        )
        if active and active.resend_after_at > now:
            request.session[CHALLENGE_SESSION_KEY] = str(active.pk)
            messages.error(
                request,
                "Please wait for the resend countdown before requesting another code.",
            )
            return redirect("admin_password_recovery")

        _invalidate_active_challenges(locked_user, now)
        otp = f"{secrets.randbelow(1_000_000):06d}"
        challenge_id = uuid.uuid4()
        challenge = AdminPasswordRecoveryChallenge.objects.create(
            id=challenge_id,
            user=locked_user,
            code_hash=_otp_digest(challenge_id, otp),
            expires_at=now + timedelta(seconds=settings.OTP_EXPIRY_SECONDS),
            resend_after_at=now
            + timedelta(seconds=settings.OTP_RESEND_COOLDOWN_SECONDS),
        )
        request.session.cycle_key()
        request.session[CHALLENGE_SESSION_KEY] = str(challenge.pk)
        request.session.pop(GRANT_SESSION_KEY, None)

    email_message = _verification_message(otp)
    delivery_error = None
    try:
        accepted = email_message.send(fail_silently=False)
    except (
        EmailDeliveryError,
        ImproperlyConfigured,
        OSError,
        SMTPException,
    ) as exc:
        delivery_error = exc
        status_code = (
            f", HTTP {exc.status_code}"
            if isinstance(exc, EmailDeliveryError) and exc.status_code
            else ""
        )
        logger.error(
            "Admin recovery OTP email delivery failed (%s%s).",
            type(exc).__name__,
            status_code,
        )
        accepted = 0

    if accepted != 1:
        challenge.consumed_at = timezone.now()
        challenge.code_hash = ""
        challenge.save(update_fields=["consumed_at", "code_hash"])
        request.session.pop(CHALLENGE_SESSION_KEY, None)
        messages.error(
            request,
            _email_failure_message(delivery_error),
        )
        return redirect("admin_password_recovery")

    provider_message_id = getattr(email_message, "provider_message_id", "")
    if provider_message_id:
        challenge.provider_message_id = provider_message_id
        challenge.save(update_fields=["provider_message_id"])
    messages.success(
        request,
        f"A verification code was accepted for delivery to {_mask_email(settings.ADMIN_RECOVERY_EMAIL)}.",
    )
    return redirect("admin_password_recovery")


def _email_failure_message(error):
    if isinstance(error, EmailDeliveryError):
        status_code = error.status_code
        if status_code in (401, 403):
            return (
                "Resend rejected the API key or sender permission. Check RESEND_API_KEY "
                "and the sender's authorization in the Resend account."
            )
        if status_code == 422:
            return (
                "Resend rejected the sender or recipient. onboarding@resend.dev can "
                "only send to a verified Resend test recipient; otherwise use a "
                "verified sender domain."
            )
        if status_code == 429:
            return "Resend is rate-limiting email requests. Wait before trying again."
        if status_code is not None and status_code >= 500:
            return "Resend is temporarily unavailable. Try again later."
    if isinstance(error, (OSError, SMTPException)):
        return "The email provider could not be reached. Try again later."
    return (
        "The verification email could not be accepted. Check the Resend API key, "
        "sender, and recipient configuration, then try again."
    )


def _record_bad_otp(request, challenge, now):
    challenge.attempts += 1
    fields = ["attempts"]
    if challenge.attempts >= settings.OTP_MAX_ATTEMPTS:
        challenge.consumed_at = now
        challenge.code_hash = ""
        fields.extend(["consumed_at", "code_hash"])
    challenge.save(update_fields=fields)
    _consume_rate_limit(
        request,
        challenge.user,
        "otp-verify",
        limit=settings.OTP_MAX_ATTEMPTS,
    )


@require_POST
def verify_password_recovery_otp(request):
    user = _configured_admin()
    challenge = _challenge_from_session(request, user)
    if not challenge or not _hash_secret_ready():
        messages.error(request, "The code is invalid or expired. Request a new code.")
        return redirect("admin_password_recovery")

    if _rate_limit_retry_after(request, user, "otp-verify"):
        messages.error(request, "The code is invalid or expired. Request a new code.")
        return redirect("admin_password_recovery")

    form = AdminRecoveryOtpForm(request.POST)
    now = timezone.now()
    verified_token = None
    valid_form = form.is_valid()
    with transaction.atomic():
        locked_challenge = (
            AdminPasswordRecoveryChallenge.objects.select_for_update()
            .select_related("user")
            .filter(pk=challenge.pk, user=user)
            .first()
        )
        if (
            not locked_challenge
            or locked_challenge.consumed_at
            or locked_challenge.verified_at
            or locked_challenge.expires_at <= now
            or locked_challenge.attempts >= settings.OTP_MAX_ATTEMPTS
            or not _authorized_user(locked_challenge.user)
        ):
            if locked_challenge and not locked_challenge.consumed_at:
                locked_challenge.consumed_at = now
                locked_challenge.code_hash = ""
                locked_challenge.save(update_fields=["consumed_at", "code_hash"])
        else:
            submitted_code = form.cleaned_data.get("otp") if valid_form else None
            submitted_hash = (
                _otp_digest(locked_challenge.pk, submitted_code)
                if submitted_code
                else ""
            )
            if not submitted_hash or not hmac.compare_digest(
                locked_challenge.code_hash,
                submitted_hash,
            ):
                _record_bad_otp(request, locked_challenge, now)
            else:
                locked_challenge.verified_at = now
                locked_challenge.code_hash = ""
                locked_challenge.save(update_fields=["verified_at", "code_hash"])
                verified_token = secrets.token_urlsafe(32)
                AdminPasswordResetGrant.objects.create(
                    challenge=locked_challenge,
                    user=locked_challenge.user,
                    token_hash=_grant_digest(verified_token),
                    expires_at=now
                    + timedelta(seconds=settings.PASSWORD_RESET_TOKEN_EXPIRY_SECONDS),
                )
                recovery_email, created = AdminRecoveryEmail.objects.get_or_create(
                    user=locked_challenge.user,
                    defaults={
                        "email": settings.ADMIN_RECOVERY_EMAIL,
                        "otp_verified_at": now,
                    },
                )
                if not created:
                    recovery_email.email = settings.ADMIN_RECOVERY_EMAIL
                    recovery_email.otp_verified_at = now
                    recovery_email.save(update_fields=["email", "otp_verified_at"])
                AdminActivity.objects.create(
                    user=locked_challenge.user.get_username(),
                    action="password_recovery_otp_verified",
                    object_type="auth.user",
                    object_id=str(locked_challenge.user_id),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )

    if not verified_token:
        messages.error(request, "The code is invalid or expired. Request a new code.")
        return redirect("admin_password_recovery")

    AdminLoginThrottle.objects.filter(
        key__in=_rate_keys(request, user, "otp-verify")
    ).delete()
    request.session.cycle_key()
    request.session.pop(CHALLENGE_SESSION_KEY, None)
    request.session[GRANT_SESSION_KEY] = verified_token
    return redirect("admin_password_recovery")


def _grant_still_valid(grant, user, token, now):
    if not grant or not _grant_is_valid(grant, user, now):
        return False
    return hmac.compare_digest(grant.token_hash, _grant_digest(token))


@require_POST
def set_recovered_password(request):
    _cleanup_expired_recovery_data()
    user = _configured_admin()
    token = request.session.get(GRANT_SESSION_KEY, "")
    grant = _grant_from_session(request, user)
    if not token or not grant:
        request.session.pop(GRANT_SESSION_KEY, None)
        messages.error(request, "The reset authorization expired. Request a new code.")
        return redirect("admin_password_recovery")

    form = None
    changed_user = None
    now = timezone.now()
    with transaction.atomic():
        locked_grant = (
            AdminPasswordResetGrant.objects.select_for_update()
            .select_related("challenge")
            .filter(pk=grant.pk)
            .first()
        )
        User = get_user_model()
        locked_user = User._default_manager.select_for_update().get(pk=user.pk)
        if _grant_still_valid(locked_grant, locked_user, token, now):
            form = AdminSetPasswordForm(locked_user, request.POST)
            if form.is_valid():
                changed_user = form.save()
                locked_grant.consumed_at = now
                locked_grant.save(update_fields=["consumed_at"])
                challenge = locked_grant.challenge
                challenge.consumed_at = now
                challenge.save(update_fields=["consumed_at"])
                recovery_email = AdminRecoveryEmail.objects.get(user=locked_user)
                recovery_email.email = settings.ADMIN_RECOVERY_EMAIL
                recovery_email.otp_verified_at = now
                recovery_email.save(update_fields=["email", "otp_verified_at"])
                AdminActivity.objects.create(
                    user=locked_user.get_username(),
                    action="password_reset_by_otp",
                    object_type="auth.user",
                    object_id=str(locked_user.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
        else:
            locked_grant = None

    if locked_grant is None:
        request.session.pop(GRANT_SESSION_KEY, None)
        messages.error(request, "The reset authorization expired. Request a new code.")
        return redirect("admin_password_recovery")
    if not changed_user:
        return _render_recovery(request, form=form)

    logout(request)
    try:
        send_admin_password_change_notification(changed_user)
    except PasswordNotificationError as exc:
        messages.warning(request, str(exc))
    else:
        messages.success(
            request,
            "The configured provider accepted a security notification for your recovery email.",
        )
    request.session[SUCCESS_SESSION_KEY] = True
    return redirect("admin_password_recovery_complete")


@require_GET
def password_recovery_complete(request):
    if not request.session.pop(SUCCESS_SESSION_KEY, False):
        return redirect("admin_password_recovery")
    response = render(request, "registration/password_recovery_complete.html")
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    return response
