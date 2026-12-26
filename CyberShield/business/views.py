import hashlib
import hmac
import json
import logging
from datetime import timedelta
from smtplib import SMTPException

from django.conf import settings
from django.contrib.admin.views.decorators import staff_member_required
from django.core.mail import send_mail
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError, transaction
from django.http import FileResponse, Http404, JsonResponse
from django.middleware.csrf import get_token
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie
from django.views.decorators.http import require_GET, require_POST

from .forms import ContactEnquiryForm
from .models import (
    CallbackRequest,
    AdminNotification,
    Enquiry,
    InternshipApplication,
    MeetingRequest,
    ProjectDocument,
    PublicSubmissionThrottle,
    SecurityReport,
    ServiceEntry,
    SupportTicket,
)


logger = logging.getLogger(__name__)
OWNER_EMAIL = "rathorrajeev089@gmail.com"
MAX_SUBMISSIONS = 5
SUBMISSION_WINDOW = timedelta(hours=1)
SUBMISSION_LOCKOUT = timedelta(hours=1)


@require_GET
@ensure_csrf_cookie
def csrf_token(request):
    return JsonResponse({"csrfToken": get_token(request)})


@require_GET
def service_directory(request):
    services = ServiceEntry.objects.filter(is_active=True).values("name", "category")
    return JsonResponse({"services": list(services)})


def _client_key(request):
    address = request.META.get("REMOTE_ADDR", "")
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        f"public-contact\0{address}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _rate_limited(key, now):
    with transaction.atomic():
        attempt, _ = PublicSubmissionThrottle.objects.select_for_update().get_or_create(
            key=key,
            defaults={"window_started_at": now},
        )
        if attempt.blocked_until and attempt.blocked_until > now:
            return True, max(1, int((attempt.blocked_until - now).total_seconds()))
        if now - attempt.window_started_at >= SUBMISSION_WINDOW:
            attempt.submissions = 0
            attempt.window_started_at = now
            attempt.blocked_until = None
        attempt.submissions += 1
        if attempt.submissions > MAX_SUBMISSIONS:
            attempt.blocked_until = now + SUBMISSION_LOCKOUT
        attempt.save(update_fields=["submissions", "window_started_at", "blocked_until"])
        if attempt.blocked_until:
            return True, int(SUBMISSION_LOCKOUT.total_seconds())
    return False, 0


def _send_enquiry_notifications(enquiry):
    if not (
        settings.EMAIL_HOST
        and settings.EMAIL_HOST_USER
        and settings.EMAIL_HOST_PASSWORD
    ):
        return False
    owner_body = (
        f"New Cyber Shield enquiry {enquiry.reference}\n"
        f"Name: {enquiry.full_name}\nEmail: {enquiry.email}\n"
        f"Phone: {enquiry.phone}\nRequest: {enquiry.get_request_type_display()}\n"
        f"Service: {enquiry.service}\nSubject: {enquiry.subject}\n\n{enquiry.message}"
    )
    customer_body = (
        f"Thank you for contacting Cyber Shield. Your enquiry reference is "
        f"{enquiry.reference}. We will review your request and respond."
    )
    try:
        send_mail(
            f"New enquiry {enquiry.reference}: {enquiry.subject}",
            owner_body,
            settings.DEFAULT_FROM_EMAIL,
            [OWNER_EMAIL],
            fail_silently=False,
        )
        send_mail(
            f"Cyber Shield enquiry received: {enquiry.reference}",
            customer_body,
            settings.DEFAULT_FROM_EMAIL,
            [enquiry.email],
            fail_silently=False,
        )
    except (OSError, SMTPException):
        logger.exception("Email delivery failed for enquiry %s", enquiry.reference)
        return False
    return True


@require_POST
def submit_contact_enquiry(request):
    if request.content_type == "application/json":
        try:
            payload = json.loads(request.body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return JsonResponse({"error": "Invalid request body."}, status=400)
        if not isinstance(payload, dict):
            return JsonResponse({"error": "Invalid request body."}, status=400)
    else:
        payload = request.POST

    form = ContactEnquiryForm(payload)
    if not form.is_valid():
        return JsonResponse({"errors": form.errors.get_json_data()}, status=400)

    values = form.cleaned_data
    duplicate = Enquiry.objects.filter(idempotency_key=values["idempotency_key"]).first()
    if duplicate:
        return JsonResponse(
            {"saved": True, "reference": duplicate.reference, "duplicate": True},
            status=200,
        )

    limited, retry_after = _rate_limited(_client_key(request), timezone.now())
    if limited:
        response = JsonResponse(
            {"error": "Too many enquiries from this connection. Please try again later."},
            status=429,
        )
        response["Retry-After"] = str(retry_after)
        return response

    enquiry = Enquiry(
        idempotency_key=values["idempotency_key"],
        request_type=values["request_type"],
        full_name=values["fullName"].strip(),
        email=values["email"].strip(),
        phone=values["phone"].strip(),
        company=values["company"].strip(),
        service=values["service"].strip(),
        budget=values["budget"].strip(),
        subject=values["subject"].strip(),
        message=values["message"].strip(),
        target_website=values["targetWebsite"].strip(),
        authorized=values["authorized"],
        privacy_consent=values["privacy"],
        preferred_time=values["preferredTime"],
    )

    try:
        with transaction.atomic():
            enquiry.full_clean()
            enquiry.save()
            if enquiry.request_type == Enquiry.RequestType.CONSULTATION:
                MeetingRequest.objects.create(
                    enquiry=enquiry,
                    preferred_at=enquiry.preferred_time,
                )
            elif enquiry.request_type == Enquiry.RequestType.CALLBACK:
                CallbackRequest.objects.create(enquiry=enquiry)
            elif enquiry.request_type == Enquiry.RequestType.SUPPORT:
                SupportTicket.objects.create(
                    enquiry=enquiry,
                    subject=enquiry.subject,
                    message=enquiry.message,
                )
            AdminNotification.objects.create(
                enquiry=enquiry,
                title=f"New {enquiry.get_request_type_display().lower()}",
                message=f"{enquiry.reference} · {enquiry.subject}",
                admin_url=f"/admin/business/enquiry/{enquiry.pk}/change/",
            )
    except IntegrityError:
        duplicate = Enquiry.objects.filter(idempotency_key=values["idempotency_key"]).first()
        if duplicate:
            return JsonResponse(
                {"saved": True, "reference": duplicate.reference, "duplicate": True},
                status=200,
            )
        logger.exception("Could not save an enquiry after an integrity error")
        return JsonResponse({"error": "Unable to save the enquiry. Please retry."}, status=500)
    except ValidationError as exc:
        return JsonResponse({"errors": exc.message_dict}, status=400)
    except DatabaseError:
        logger.exception("Could not save an enquiry")
        return JsonResponse({"error": "Unable to save the enquiry. Please retry."}, status=500)

    email_sent = _send_enquiry_notifications(enquiry)
    return JsonResponse(
        {
            "saved": True,
            "reference": enquiry.reference,
            "emailSent": email_sent,
        },
        status=201,
    )


@staff_member_required(login_url=settings.LOGIN_URL)
def private_file_download(request, kind, pk):
    models_by_kind = {
        "security-report": (SecurityReport, "file"),
        "project-document": (ProjectDocument, "file"),
        "resume": (InternshipApplication, "resume"),
    }
    if kind not in models_by_kind:
        raise Http404
    model, field_name = models_by_kind[kind]
    if not (
        request.user.has_perm(
            f"{model._meta.app_label}.view_{model._meta.model_name}"
        )
        or request.user.has_perm(
            f"{model._meta.app_label}.change_{model._meta.model_name}"
        )
    ):
        raise Http404
    record = model.objects.filter(pk=pk).first()
    if record is None:
        raise Http404
    file_field = getattr(record, field_name)
    if not file_field:
        raise Http404
    try:
        file_handle = file_field.open("rb")
    except OSError as exc:
        logger.exception("Could not open private upload %s", file_field.name)
        raise Http404 from exc

    response = FileResponse(
        file_handle,
        as_attachment=True,
        filename=file_field.name.rsplit("/", 1)[-1],
        content_type="application/pdf",
    )
    response["Cache-Control"] = "private, no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response
