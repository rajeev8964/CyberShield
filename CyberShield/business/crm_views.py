import csv
import hashlib
import hmac
import io
import json
import secrets
import string
from datetime import date, datetime, timedelta
from decimal import Decimal
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm, PasswordResetForm
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.views import PasswordResetConfirmView
from django.contrib.sessions.models import Session
from django.contrib.admin.views.decorators import staff_member_required
from django.core.exceptions import ValidationError
from django.core.mail import BadHeaderError
from smtplib import SMTPException
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Case, Count, IntegerField, Q, Sum, Value, When
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST
from openpyxl import Workbook, load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from defusedxml.common import DefusedXmlException

from admin_security.forms import (
    LOGIN_WINDOW,
    _clear_login_limit,
    _record_login_event,
)
from admin_security.models import AdminLoginThrottle

from .crm_forms import (
    CommissionRuleForm,
    EmployeeAdministrativeActionForm,
    ExecutiveCreateForm,
    ExecutiveForm,
    ExecutiveProfileForm,
    InterestedClientRequestForm,
    InterestedRequestReviewForm,
    LeadAssignmentForm,
    LeadCallForm,
    LeadCreateForm,
    employee_for_user,
)
from .models import (
    AdminActivity,
    CallingAdminNotification,
    Client,
    CommissionRule,
    Employee,
    Enquiry,
    ExecutiveCommission,
    ExecutiveNotification,
    InterestedClientRequest,
    Lead,
    LeadImport,
    LeadAssignment,
    LeadCall,
    Payment,
    PasswordSecurityEvent,
    Project,
)


IMPORT_FIELD_LABELS = {
    "source_lead_id": "Lead ID",
    "client_name": "Client name",
    "business_name": "Business name",
    "contact_person": "Contact person",
    "phone": "Phone number",
    "email": "Email",
    "location": "Location",
    "category": "Business category",
    "address": "Address",
    "website_url": "Existing website URL",
    "notes": "Additional notes",
}
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ROWS = 500
MAX_IMPORT_COLUMNS = 30
COMPLETED_CALL_OUTCOMES = (
    Lead.Status.CONTACTED,
    Lead.Status.INTERESTED,
    Lead.Status.NOT_INTERESTED,
    Lead.Status.FOLLOW_UP,
    Lead.Status.CALL_BACK_LATER,
    Lead.Status.PROPOSAL,
    Lead.Status.CONVERTED,
    Lead.Status.DO_NOT_CALL,
)


def _notify_calling_admins(kind, title, message, employee=None):
    return CallingAdminNotification.objects.create(
        kind=kind,
        title=title,
        message=message[:500],
        employee=employee,
    )


class ExecutivePasswordResetForm(PasswordResetForm):
    def get_users(self, email):
        matching = super().get_users(email)
        allowed_ids = set(
            Employee.objects.filter(
                role=Employee.Role.CALLING_EXECUTIVE,
                status=Employee.Status.ACTIVE,
                user__is_active=True,
                email__iexact=email,
            ).values_list("user_id", flat=True)
        )
        return (user for user in matching if user.pk in allowed_ids)


def _is_executive_login_user(user):
    return bool(
        user
        and user.is_active
        and not user.is_staff
        and not user.is_superuser
        and Employee.objects.filter(
            user=user,
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
        ).exists()
    )


def _staff_login_key(value):
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _crm_login_limit(request, username):
    address = request.META.get("REMOTE_ADDR", "")
    return (
        _staff_login_key(f"staff-login-ip\0{address}"),
        _staff_login_key(f"staff-login-user\0{username.strip().casefold()}"),
    )


def _take_staff_login_attempt(request, username):
    now = timezone.now()
    keys = _crm_login_limit(request, username)
    window_start = now - LOGIN_WINDOW
    with transaction.atomic():
        rows = list(AdminLoginThrottle.objects.select_for_update().filter(key__in=keys))
        from admin_security.models import SecurityPolicy

        policy = SecurityPolicy.current()
        policy_limit = policy.max_failed_login_attempts
        if any(row.locked_until and row.locked_until > now for row in rows):
            return True
        for key in keys:
            row = next((item for item in rows if item.key == key), None)
            if row is None:
                row, created = AdminLoginThrottle.objects.get_or_create(
                    key=key,
                    defaults={"failures": 1, "window_started_at": now},
                )
                if not created:
                    row.failures += 1
                    row.window_started_at = now
            else:
                if row.window_started_at < window_start:
                    row.failures = 0
                    row.window_started_at = now
                row.failures += 1
            row.locked_until = (
                now + timedelta(minutes=policy.login_lockout_minutes)
                if row.failures >= policy_limit
                else None
            )
            row.save(update_fields=["failures", "window_started_at", "locked_until"])
    return False


def _clear_staff_login_attempts(request, username):
    AdminLoginThrottle.objects.filter(key__in=_crm_login_limit(request, username)).delete()


def staff_login(request):
    if request.user.is_authenticated and _is_executive_login_user(request.user):
        employee = employee_for_user(request.user)
        if employee and employee.must_change_password:
            return redirect("crm:change-password")
        if employee and not employee.profile_completed:
            return redirect("crm:profile")
        return redirect("crm:dashboard")
    error = ""
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        throttled = _take_staff_login_attempt(request, username)
        user = None
        if not throttled and username and password:
            User = get_user_model()
            candidate = User._default_manager.filter(
                employee_record__employee_id__iexact=username,
                employee_record__status=Employee.Status.ACTIVE,
                is_active=True,
                is_staff=False,
                is_superuser=False,
            ).select_related("employee_record").first()
            if (
                candidate
                and candidate.check_password(password)
                and _is_executive_login_user(candidate)
                and not (
                    candidate.employee_record.must_change_password
                    and candidate.employee_record.temporary_password_expires_at
                    and candidate.employee_record.temporary_password_expires_at <= timezone.now()
                )
            ):
                user = candidate
        if user:
            _clear_staff_login_attempts(request, username)
            login(request, user)
            employee = user.employee_record
            AdminActivity.objects.create(
                user=user.get_username(),
                action="executive_login",
                object_type="calling_executive",
                object_id=str(user.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            if not PasswordSecurityEvent.objects.filter(
                employee=employee,
                kind=PasswordSecurityEvent.Kind.FIRST_LOGIN,
            ).exists():
                PasswordSecurityEvent.objects.create(
                    employee=employee,
                    kind=PasswordSecurityEvent.Kind.FIRST_LOGIN,
                    changed_by=PasswordSecurityEvent.ChangedBy.SYSTEM,
                    actor=user,
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                AdminActivity.objects.create(
                    user=user.get_username(),
                    action="executive_first_login",
                    object_type=Employee._meta.label,
                    object_id=str(employee.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                _notify_calling_admins(
                    CallingAdminNotification.Kind.FIRST_LOGIN,
                    "Calling executive first login",
                    f"{employee.employee_id} signed in for the first time.",
                    employee,
                )
            if employee.must_change_password:
                return redirect("crm:change-password")
            if not employee.profile_completed:
                return redirect("crm:profile")
            destination = request.POST.get("next", "")
            if destination and url_has_allowed_host_and_scheme(
                destination, allowed_hosts={request.get_host()}, require_https=request.is_secure()
            ):
                return redirect(destination)
            return redirect("crm:dashboard")
        _record_login_event(request, username, False)
        error = (
            "Too many attempts. Try again later."
            if throttled
            else "The employee ID or password is not correct, or the temporary credential has expired."
        )
    return render(request, "crm/login.html", {"error": error, "next": request.GET.get("next", "")})


@require_POST
def staff_logout(request):
    if request.user.is_authenticated:
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="executive_logout",
            object_type="calling_executive",
            object_id=str(request.user.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
    logout(request)
    return redirect("crm:login")


def staff_forgot_password(request):
    confirmation = False
    form = ExecutivePasswordResetForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        try:
            form.save(
                request=request,
                use_https=request.is_secure(),
                email_template_name="crm/password_reset_email.html",
                subject_template_name="crm/password_reset_subject.txt",
                from_email=settings.DEFAULT_FROM_EMAIL,
            )
        except (BadHeaderError, OSError, SMTPException):
            messages.error(request, "Password recovery is temporarily unavailable.")
        else:
            confirmation = True
    return render(
        request,
        "crm/forgot_password.html",
        {"form": form, "confirmation": confirmation},
    )


class ExecutivePasswordResetConfirmView(PasswordResetConfirmView):
    template_name = "crm/password_reset_confirm.html"
    success_url = reverse_lazy("password_reset_complete")

    def form_valid(self, form):
        with transaction.atomic():
            response = super().form_valid(form)
            user = form.user
            employee = Employee.objects.filter(
                user=user,
                role=Employee.Role.CALLING_EXECUTIVE,
            ).first()
            if employee:
                now = timezone.now()
                employee.must_change_password = False
                employee.password_reset_required = False
                employee.temporary_password_expires_at = None
                employee.last_password_change_at = now
                employee.last_password_reset_at = now
                employee.password_change_count += 1
                employee.first_password_changed_at = employee.first_password_changed_at or now
                employee.save(
                    update_fields=[
                        "must_change_password",
                        "password_reset_required",
                        "temporary_password_expires_at",
                        "last_password_change_at",
                        "last_password_reset_at",
                        "password_change_count",
                        "first_password_changed_at",
                        "updated_at",
                    ]
                )
                PasswordSecurityEvent.objects.create(
                    employee=employee,
                    kind=PasswordSecurityEvent.Kind.PASSWORD_RESET,
                    changed_by=PasswordSecurityEvent.ChangedBy.EMPLOYEE,
                    actor=user,
                )
                AdminActivity.objects.create(
                    user=user.get_username(),
                    action="executive_password_reset",
                    object_type=Employee._meta.label,
                    object_id=str(employee.pk),
                )
                _notify_calling_admins(
                    CallingAdminNotification.Kind.PASSWORD_CHANGED,
                    "Employee password reset",
                    f"{employee.employee_id} reset their password through account recovery.",
                    employee,
                )
        return response


def _executive_page(view):
    @login_required(login_url="/staff/login/")
    def wrapped(request, *args, **kwargs):
        employee = employee_for_user(request.user)
        if employee is None:
            logout(request)
            return render(request, "403.html", status=403)
        request.crm_employee = employee
        request.crm_unread_count = employee.crm_notifications.filter(
            read_at__isnull=True
        ).count()
        if employee.must_change_password and view.__name__ != "executive_change_password":
            return redirect("crm:change-password")
        if (
            not employee.profile_completed
            and view.__name__ not in ("executive_profile", "executive_change_password")
        ):
            return redirect("crm:profile")
        return view(request, *args, **kwargs)

    return wrapped


@_executive_page
def executive_dashboard(request):
    employee = request.crm_employee
    today = timezone.localdate()
    month_start = today.replace(day=1)
    leads = Lead.objects.filter(assigned_employee=employee)
    calls = LeadCall.objects.filter(employee=employee)
    search = request.GET.get("search", "").strip()
    status_filter = request.GET.get("status", "").strip()
    if search:
        leads = leads.filter(
            Q(lead_id__icontains=search)
            | Q(client_name__icontains=search)
            | Q(business_name__icontains=search)
            | Q(phone__icontains=search)
            | Q(email__icontains=search)
        )
    if status_filter in Lead.Status.values:
        leads = leads.filter(status=status_filter)
    lead_page = Paginator(leads.select_related("assigned_employee"), 50).get_page(
        request.GET.get("page")
    )
    today_calls = calls.filter(called_at__date=today).count()
    completed_calls = calls.filter(
        called_at__date=today,
        outcome__in=COMPLETED_CALL_OUTCOMES,
    ).count()
    assigned = Lead.objects.filter(assigned_employee=employee)
    notifications = employee.crm_notifications.filter(read_at__isnull=True)[:8]
    commission_totals = {
        row["status"]: row["total"]
        for row in employee.commissions.values("status").annotate(total=Sum("amount"))
    }
    context = {
        "employee": employee,
        "leads": lead_page,
        "lead_page": lead_page,
        "status_choices": Lead.Status.choices,
        "search": search,
        "status_filter": status_filter,
        "total_leads": assigned.count(),
        "remaining_leads": assigned.exclude(
            status__in=(Lead.Status.CONVERTED, Lead.Status.DO_NOT_CALL)
        ).count(),
        "today_calls": today_calls,
        "completed_calls": completed_calls,
        "interested_clients": assigned.filter(status=Lead.Status.INTERESTED).count(),
        "not_interested": assigned.filter(status=Lead.Status.NOT_INTERESTED).count(),
        "pending_followups": assigned.filter(
            status__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER),
            next_follow_up__isnull=False,
        ).count(),
        "converted_projects": assigned.filter(status=Lead.Status.CONVERTED).count(),
        "target_progress": (
            min(100, int(calls.filter(called_at__date__gte=month_start).count() * 100 / employee.calling_target))
            if employee.calling_target else 0
        ),
        "calling_target": employee.calling_target,
        "month_calls": calls.filter(called_at__date__gte=month_start).count(),
        "commissions": employee.commissions.all()[:8],
        "pending_commission": commission_totals.get(ExecutiveCommission.Status.PENDING, Decimal("0.00")),
        "approved_commission": commission_totals.get(ExecutiveCommission.Status.APPROVED, Decimal("0.00")),
        "paid_commission": commission_totals.get(ExecutiveCommission.Status.PAID, Decimal("0.00")),
        "notifications": notifications,
        "recent_calls": calls.select_related("lead")[:6],
        "overdue_followups": assigned.filter(
            status__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER),
            next_follow_up__isnull=False,
            next_follow_up__lte=timezone.now(),
        )[:8],
        "upcoming_followups": assigned.filter(
            status__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER),
            next_follow_up__isnull=False,
            next_follow_up__gt=timezone.now(),
        )[:8],
    }
    return render(request, "crm/dashboard.html", context)


@_executive_page
def staff_leads(request):
    employee = request.crm_employee
    leads = Lead.objects.filter(assigned_employee=employee)
    search = request.GET.get("search", "").strip()
    status_filter = request.GET.get("status", "").strip()
    if search:
        leads = leads.filter(
            Q(lead_id__icontains=search)
            | Q(client_name__icontains=search)
            | Q(business_name__icontains=search)
            | Q(phone__icontains=search)
        )
    if status_filter in Lead.Status.values:
        leads = leads.filter(status=status_filter)
    page = Paginator(leads, 50).get_page(request.GET.get("page"))
    return render(
        request,
        "crm/leads.html",
        {
            "employee": employee,
            "leads": page,
            "status_choices": Lead.Status.choices,
            "search": search,
            "status_filter": status_filter,
        },
    )


@_executive_page
def staff_call_history(request):
    calls = LeadCall.objects.filter(
        employee=request.crm_employee
    ).select_related("lead")
    search = request.GET.get("search", "").strip()
    date_from = request.GET.get("date_from", "").strip()
    date_to = request.GET.get("date_to", "").strip()
    outcome = request.GET.get("outcome", "").strip()
    if search:
        calls = calls.filter(
            Q(lead__client_name__icontains=search)
            | Q(lead__phone__icontains=search)
            | Q(notes__icontains=search)
        )
    if date_from:
        calls = calls.filter(called_at__date__gte=date_from)
    if date_to:
        calls = calls.filter(called_at__date__lte=date_to)
    if outcome in Lead.Status.values:
        calls = calls.filter(outcome=outcome)
    return render(
        request,
        "crm/call_history.html",
        {
            "employee": request.crm_employee,
            "calls": Paginator(calls, 50).get_page(request.GET.get("page")),
            "search": search,
            "date_from": date_from,
            "date_to": date_to,
            "outcome": outcome,
            "outcome_choices": Lead.Status.choices,
        },
    )


@_executive_page
def staff_follow_ups(request):
    employee = request.crm_employee
    if request.method == "POST":
        lead = get_object_or_404(
            Lead,
            pk=request.POST.get("lead"),
            assigned_employee=employee,
        )
        action = request.POST.get("action")
        if action == "complete":
            lead.status = Lead.Status.CONTACTED
            lead.next_follow_up = None
            lead.save(update_fields=["status", "next_follow_up", "updated_at"])
            LeadCall.objects.create(
                lead=lead,
                employee=employee,
                outcome=Lead.Status.CONTACTED,
                notes="Follow-up completed.",
                called_at=timezone.now(),
            )
            messages.success(request, "Follow-up marked complete.")
        elif action == "reschedule":
            raw = request.POST.get("follow_up")
            try:
                scheduled = datetime.fromisoformat(raw)
                if timezone.is_naive(scheduled):
                    scheduled = timezone.make_aware(scheduled, timezone.get_current_timezone())
                if scheduled <= timezone.now():
                    raise ValueError
            except (TypeError, ValueError):
                messages.error(request, "Choose a valid future follow-up date and time.")
                return redirect("crm:follow-ups")
            lead.next_follow_up = scheduled
            lead.save(update_fields=["next_follow_up", "updated_at"])
            messages.success(request, "Follow-up rescheduled.")
        return redirect("crm:follow-ups")
    assigned = Lead.objects.filter(
        assigned_employee=employee,
        status__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER),
        next_follow_up__isnull=False,
    )
    now = timezone.now()
    today_start = timezone.make_aware(
        datetime.combine(timezone.localdate(), datetime.min.time()),
        timezone.get_current_timezone(),
    )
    today_end = today_start + timedelta(days=1)
    return render(
        request,
        "crm/follow_ups.html",
        {
            "employee": employee,
            "today": assigned.filter(next_follow_up__gte=today_start, next_follow_up__lt=today_end),
            "overdue": assigned.filter(next_follow_up__lte=now),
            "upcoming": assigned.filter(next_follow_up__gt=now),
            "completed": LeadCall.objects.filter(
                employee=employee,
                outcome=Lead.Status.FOLLOW_UP,
            ).exclude(lead__status=Lead.Status.FOLLOW_UP).select_related("lead")[:50],
        },
    )


@_executive_page
def staff_clients(request):
    requests = InterestedClientRequest.objects.filter(
        executive=request.crm_employee
    ).select_related("lead", "project")
    return render(
        request,
        "crm/clients.html",
        {"employee": request.crm_employee, "requests": Paginator(requests, 50).get_page(request.GET.get("page"))},
    )


@_executive_page
def staff_commission(request):
    commissions = ExecutiveCommission.objects.filter(
        executive=request.crm_employee
    ).select_related("project", "payment", "rule")
    totals = commissions.values("status").annotate(total=Sum("amount"))
    totals_by_status = {row["status"]: row["total"] for row in totals}
    return render(
        request,
        "crm/commission.html",
        {
            "employee": request.crm_employee,
            "commissions": Paginator(commissions, 50).get_page(request.GET.get("page")),
            "pending_total": totals_by_status.get(ExecutiveCommission.Status.PENDING, Decimal("0.00")),
            "approved_total": totals_by_status.get(ExecutiveCommission.Status.APPROVED, Decimal("0.00")),
            "paid_total": totals_by_status.get(ExecutiveCommission.Status.PAID, Decimal("0.00")),
        },
    )


@_executive_page
def staff_notifications(request):
    notifications = request.crm_employee.crm_notifications.all()
    return render(
        request,
        "crm/notifications.html",
        {"employee": request.crm_employee, "notifications": Paginator(notifications, 50).get_page(request.GET.get("page"))},
    )


@_executive_page
def staff_settings(request):
    return redirect("crm:profile")


@_executive_page
def staff_profile_photo(request):
    employee = request.crm_employee
    if not employee.profile_picture:
        raise Http404
    image = employee.profile_picture.open("rb")
    header = image.read(12)
    image.seek(0)
    if header.startswith(b"\xff\xd8\xff"):
        content_type = "image/jpeg"
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        content_type = "image/png"
    elif header.startswith((b"GIF87a", b"GIF89a")):
        content_type = "image/gif"
    elif header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        content_type = "image/webp"
    else:
        image.close()
        raise Http404
    response = FileResponse(image, content_type=content_type)
    response["Content-Disposition"] = "inline"
    response["Cache-Control"] = "private, no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response


@_executive_page
def lead_call(request, pk):
    employee = request.crm_employee
    lead = get_object_or_404(Lead, pk=pk, assigned_employee=employee)
    if (
        not lead.outreach_authorized
        or lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED)
    ):
        return render(request, "403.html", status=403)
    if request.method == "POST":
        form = LeadCallForm(request.POST)
        if form.is_valid():
            with transaction.atomic():
                locked_lead = get_object_or_404(
                    Lead.objects.select_for_update(),
                    pk=pk,
                    assigned_employee=employee,
                )
                if (
                    not locked_lead.outreach_authorized
                    or locked_lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED)
                ):
                    return render(request, "403.html", status=403)
                call = form.save(commit=False)
                call.lead = locked_lead
                call.employee = employee
                call.called_at = timezone.now()
                call.save()
                locked_lead.status = call.outcome
                locked_lead.next_follow_up = (
                    call.next_follow_up
                    if call.outcome in (Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER)
                    else None
                )
                locked_lead.save(
                    update_fields=["status", "next_follow_up", "updated_at"]
                )
                if call.outcome in (Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER) and call.next_follow_up:
                    ExecutiveNotification.objects.create(
                        employee=employee,
                        title="Follow-up scheduled",
                        message=f"Follow up with {locked_lead.client_name} on {timezone.localtime(call.next_follow_up):%b %d at %I:%M %p}.",
                    )
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="lead_call_recorded",
                object_type=Lead._meta.label,
                object_id=str(lead.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            messages.success(request, "Call outcome saved.")
            if call.outcome == Lead.Status.INTERESTED:
                return redirect("crm:interest-request", pk=lead.pk)
            return redirect("crm:dashboard")
    else:
        form = LeadCallForm()
    return render(
        request,
        "crm/call_form.html",
        {"employee": employee, "lead": lead, "form": form, "history": lead.calls.select_related("employee")[:20]},
    )


@_executive_page
def submit_interest_request(request, pk):
    employee = request.crm_employee
    lead = get_object_or_404(Lead, pk=pk, assigned_employee=employee)
    if (
        not lead.outreach_authorized
        or lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED)
    ):
        return render(request, "403.html", status=403)
    if request.method == "POST":
        form = InterestedClientRequestForm(request.POST)
        if form.is_valid():
            with transaction.atomic():
                lead = get_object_or_404(
                    Lead.objects.select_for_update(),
                    pk=pk,
                    assigned_employee=employee,
                )
                if (
                    not lead.outreach_authorized
                    or lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED)
                ):
                    return render(request, "403.html", status=403)
                if InterestedClientRequest.objects.filter(
                    lead=lead,
                    service__iexact=form.cleaned_data["service"],
                    status__in=(
                        InterestedClientRequest.Status.PENDING,
                        InterestedClientRequest.Status.APPROVED,
                    ),
                ).exists():
                    messages.error(
                        request,
                        "A current request for this lead and service already exists.",
                    )
                    return redirect("crm:dashboard")
                item = form.save(commit=False)
                item.lead = lead
                item.executive = employee
                item.save()
                details = (
                    f"Calling executive request. Category: {item.business_category}. "
                    f"Website type: {item.get_website_type_display()}. "
                    f"Delivery timeline: {item.delivery_timeline}. "
                    f"Features: {item.required_features}. Requirements: {item.project_requirements}. "
                    f"Additional notes: {item.additional_notes}"
                )[:1500]
                enquiry = Enquiry.objects.create(
                    request_type=Enquiry.RequestType.GENERAL,
                    full_name=item.client_name[:80],
                    email=item.email,
                    phone=item.contact_number[:20],
                    company=item.business_name[:120],
                    service=item.service[:120],
                    budget=str(item.estimated_budget or ""),
                    subject=f"Calling executive: {item.service}"[:160],
                    message=details,
                    target_website="",
                    status=Enquiry.Status.NEW,
                )
                item.enquiry = enquiry
                item.save(update_fields=["enquiry", "updated_at"])
                lead.status = Lead.Status.INTERESTED
                lead.next_follow_up = None
                lead.save(update_fields=["status", "next_follow_up", "updated_at"])
            _notify_calling_admins(
                CallingAdminNotification.Kind.INTERESTED_REQUEST,
                "Interested client request submitted",
                f"{employee.employee_id} submitted a requirements request for lead {lead.lead_id}.",
                employee,
            )
            messages.success(request, "Interested client request sent to the founder for review.")
            return redirect("crm:dashboard")
    else:
        form = InterestedClientRequestForm(
            initial={
                "client_name": lead.client_name,
                "business_name": lead.business_name,
                "contact_number": lead.phone,
                "email": lead.email,
                "location": lead.location,
                "business_category": lead.category,
                "existing_website": lead.website_url,
            }
        )
    return render(
        request,
        "crm/interest_form.html",
        {"employee": employee, "lead": lead, "form": form},
    )


@_executive_page
def executive_profile(request):
    employee = request.crm_employee
    if request.method == "POST" and request.POST.get("remove_photo"):
        if employee.profile_picture:
            employee.profile_picture.delete(save=True)
        messages.success(request, "Your profile photo was removed.")
        return redirect("crm:profile")
    profile_form = ExecutiveProfileForm(
        request.POST or None,
        request.FILES or None,
        instance=employee,
    )
    if request.method == "POST" and profile_form.is_valid():
        employee = profile_form.save(commit=False)
        if request.POST.get("remove_photo") and employee.profile_picture:
            employee.profile_picture.delete(save=False)
        employee.profile_completed = all(
            (
                bool(employee.name.strip()),
                bool(employee.email),
                bool(employee.phone.strip()),
                bool(employee.date_of_birth),
                bool(employee.address.strip()),
                bool(employee.city.strip()),
                bool(employee.state.strip()),
                bool(employee.postal_code.strip()),
            )
        )
        employee.save()
        request.user.email = employee.email or ""
        names = employee.name.split(maxsplit=1)
        request.user.first_name = names[0]
        request.user.last_name = names[1] if len(names) > 1 else ""
        request.user.save(update_fields=["email", "first_name", "last_name"])
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="executive_profile_completed",
            object_type=Employee._meta.label,
            object_id=str(employee.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        _notify_calling_admins(
            CallingAdminNotification.Kind.PROFILE_COMPLETED,
            "Employee profile completed",
            f"{employee.employee_id} completed their staff profile.",
            employee,
        )
        messages.success(request, "Your employee profile is complete.")
        return redirect("crm:dashboard")
    missing_fields = []
    required_values = (
        ("Full name", employee.name),
        ("Email address", employee.email),
        ("Phone number", employee.phone),
        ("Date of birth", employee.date_of_birth),
        ("Address", employee.address),
        ("City", employee.city),
        ("State", employee.state),
        ("Postal code", employee.postal_code),
    )
    missing_fields = [label for label, value in required_values if not value]
    return render(
        request,
        "crm/profile.html",
        {
            "employee": employee,
            "profile_form": profile_form,
            "photo_storage_ready": settings.PROFILE_PHOTO_STORAGE_CONFIGURED,
            "missing_profile_fields": missing_fields,
        },
    )


@_executive_page
def executive_change_password(request):
    employee = request.crm_employee
    form = PasswordChangeForm(request.user, request.POST or None)
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            user = form.save()
            now = timezone.now()
            employee.must_change_password = False
            employee.password_reset_required = False
            employee.temporary_password_expires_at = None
            employee.password_change_count += 1
            employee.last_password_change_at = now
            employee.first_password_changed_at = employee.first_password_changed_at or now
            employee.save(
                update_fields=[
                    "must_change_password",
                    "password_reset_required",
                    "temporary_password_expires_at",
                    "password_change_count",
                    "last_password_change_at",
                    "first_password_changed_at",
                    "updated_at",
                ]
            )
            PasswordSecurityEvent.objects.create(
                employee=employee,
                kind=PasswordSecurityEvent.Kind.PASSWORD_CHANGED,
                changed_by=PasswordSecurityEvent.ChangedBy.EMPLOYEE,
                actor=user,
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            AdminActivity.objects.create(
                user=user.get_username(),
                action="executive_password_changed",
                object_type=Employee._meta.label,
                object_id=str(employee.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            _notify_calling_admins(
                CallingAdminNotification.Kind.PASSWORD_CHANGED,
                "Employee password changed",
                f"{employee.employee_id} changed their password.",
                employee,
            )
        update_session_auth_hash(request, user)
        messages.success(request, "Your password has been changed.")
        if not employee.profile_completed:
            return redirect("crm:profile")
        return redirect("crm:dashboard")
    return render(
        request,
        "crm/change_password.html",
        {"employee": employee, "form": form, "forced": employee.must_change_password},
    )


def _administrator_required(view):
    @staff_member_required(login_url=settings.LOGIN_URL)
    def wrapped(request, *args, **kwargs):
        if not (
            request.user.is_superuser
            or (
                request.user.has_perm("business.add_employee")
                and request.user.has_perm("business.change_employee")
            )
        ):
            return render(request, "403.html", status=403)
        return view(request, *args, **kwargs)

    return wrapped


@_administrator_required
def executive_management(request):
    employees = Employee.objects.filter(
        role=Employee.Role.CALLING_EXECUTIVE
    ).select_related("user").annotate(
        lead_count=Count("calling_leads", distinct=True),
        call_count=Count("lead_calls", distinct=True),
    )
    search = request.GET.get("search", "").strip()
    status_filter = request.GET.get("status", "").strip()
    if search:
        employees = employees.filter(
            Q(employee_id__icontains=search)
            | Q(name__icontains=search)
            | Q(email__icontains=search)
        )
    if status_filter in Employee.Status.values:
        employees = employees.filter(status=status_filter)
    token_pool = []
    for employee in employees:
        token = secrets.token_urlsafe(24)
        employee.action_token = token
        token_pool.append(token)
    request.session["executive_action_tokens"] = token_pool
    lead_search = request.GET.get("lead_search", "").strip()
    assignable_leads = Lead.objects.select_related("assigned_employee")
    if lead_search:
        assignable_leads = assignable_leads.filter(
            Q(lead_id__icontains=lead_search)
            | Q(client_name__icontains=lead_search)
            | Q(business_name__icontains=lead_search)
            | Q(phone__icontains=lead_search)
            | Q(email__icontains=lead_search)
        )
    lead_page = Paginator(assignable_leads, 50).get_page(
        request.GET.get("lead_page")
    )
    return render(
        request,
        "admin_dashboard/executive_list.html",
        {
            "section_title": "Calling Executives",
            "employees": employees,
            "employee_statuses": Employee.Status.choices,
            "status_filter": status_filter,
            "search": search,
            "assignment_form": LeadAssignmentForm(),
            "leads_to_assign": lead_page,
            "lead_page": lead_page,
            "lead_search": lead_search,
        },
    )


def _new_temporary_password():
    chooser = secrets.SystemRandom()
    groups = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        "!@#$%^&*()-_=+",
    )
    while True:
        password = [chooser.choice(group) for group in groups]
        password.extend(chooser.choice("".join(groups)) for _ in range(24))
        chooser.shuffle(password)
        candidate = "".join(password)
        try:
            validate_password(candidate)
        except ValidationError:
            continue
        return candidate


@_administrator_required
def executive_edit(request, pk=None):
    if pk is None:
        return _executive_create(request)
    employee = get_object_or_404(
        Employee.objects.select_related("user"),
        pk=pk,
        role=Employee.Role.CALLING_EXECUTIVE,
    )
    if request.method == "POST":
        form = ExecutiveForm(request.POST, request.FILES, instance=employee)
        if form.is_valid():
            if employee.user_id and (
                employee.user.is_staff or employee.user.is_superuser
            ):
                form.add_error(
                    None,
                    "This login has elevated Django access and cannot be managed as an executive account.",
                )
                return render(
                    request,
                    "admin_dashboard/executive_form.html",
                    {
                        "section_title": "Edit Calling Executive",
                        "form": form,
                        "employee": employee,
                    },
                )
            with transaction.atomic():
                current = form.save(commit=False)
                previous_status = employee.status
                current.role = Employee.Role.CALLING_EXECUTIVE
                current.department = "Calling"
                current.designation = "Calling Executive"
                current.profile_completed = employee.profile_completed or bool(
                    current.name
                    and current.email
                    and current.phone
                    and current.date_of_birth
                    and current.address
                    and current.city
                    and current.state
                    and current.postal_code
                    and current.profile_picture
                )
                current.save()
                if employee.user_id:
                    employee.user.email = current.email or ""
                    employee.user.is_active = current.status == Employee.Status.ACTIVE
                    employee.user.save(
                        update_fields=["email", "is_active"]
                    )
                if previous_status != current.status:
                    event_kind = (
                        PasswordSecurityEvent.Kind.ACCOUNT_SUSPENDED
                        if current.status in (Employee.Status.SUSPENDED, Employee.Status.ARCHIVED)
                        else PasswordSecurityEvent.Kind.ACCOUNT_REACTIVATED
                    )
                    PasswordSecurityEvent.objects.create(
                        employee=current,
                        kind=event_kind,
                        changed_by=PasswordSecurityEvent.ChangedBy.ADMINISTRATOR,
                        actor=request.user,
                        ip_address=request.META.get("REMOTE_ADDR") or None,
                    )
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="executive_updated",
                object_type=Employee._meta.label,
                object_id=str(current.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            messages.success(request, "Executive account details saved.")
            return redirect("dashboard:calling-executives")
    else:
        form = ExecutiveForm(instance=employee)
    return render(
        request,
        "admin_dashboard/executive_form.html",
        {"section_title": "Edit Calling Executive", "form": form, "employee": employee},
    )


def _executive_create(request):
    form = ExecutiveCreateForm(request.POST or None)
    tokens = request.session.get("executive_create_tokens", [])
    credential_token = request.POST.get("creation_token", "")
    if request.method == "GET":
        credential_token = secrets.token_urlsafe(24)
        tokens = (tokens + [credential_token])[-5:]
        request.session["executive_create_tokens"] = tokens
    elif form.is_valid():
        if credential_token not in tokens:
            form.add_error(None, "This account-creation form has expired. Reload and try again.")
        else:
            tokens.remove(credential_token)
            request.session["executive_create_tokens"] = tokens
            User = get_user_model()
            status = form.cleaned_data["status"]
            temporary_password = (
                form.cleaned_data["temporary_password"] or _new_temporary_password()
            )
            with transaction.atomic():
                employee = Employee.objects.create(
                    name="",
                    email=None,
                    role=Employee.Role.CALLING_EXECUTIVE,
                    status=status,
                    department="Calling",
                    designation="Calling Executive",
                    joined_at=timezone.localdate(),
                )
                employee_id = f"CS-CE-{employee.pk:04d}"
                while (
                    Employee.objects.filter(employee_id__iexact=employee_id).exists()
                    or User._default_manager.filter(
                        **{f"{User.USERNAME_FIELD}__iexact": employee_id}
                    ).exists()
                ):
                    employee_id = f"CS-CE-{employee.pk:04d}-{secrets.token_hex(2).upper()}"
                employee.employee_id = employee_id
                employee.save(update_fields=["employee_id"])
                user = User(username=employee_id, email="")
                user.set_password(temporary_password)
                user.is_active = status == Employee.Status.ACTIVE
                user.is_staff = False
                user.is_superuser = False
                user.save()
                employee.user = user
                employee.must_change_password = True
                employee.password_reset_required = True
                employee.temporary_password_expires_at = timezone.now() + timedelta(hours=24)
                employee.save(
                    update_fields=[
                        "user",
                        "must_change_password",
                        "password_reset_required",
                        "temporary_password_expires_at",
                        "updated_at",
                    ]
                )
                PasswordSecurityEvent.objects.create(
                    employee=employee,
                    kind=PasswordSecurityEvent.Kind.TEMPORARY_CREDENTIAL_CREATED,
                    changed_by=PasswordSecurityEvent.ChangedBy.ADMINISTRATOR,
                    actor=request.user,
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="executive_created",
                    object_type=Employee._meta.label,
                    object_id=str(employee.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
            # Keep the one-time password only in this response, not sessions or database fields.
            response = render(
                request,
                "admin_dashboard/temporary_credentials.html",
                {
                    "section_title": "Temporary Staff Credentials",
                    "employee": employee,
                    "temporary_password": temporary_password,
                },
            )
            response["Cache-Control"] = "no-store, private"
            return response
    return render(
        request,
        "admin_dashboard/executive_form.html",
        {
            "section_title": "Create Calling Executive Account",
            "form": form,
            "creation_token": credential_token,
        },
    )


def _revoke_employee_sessions(employee):
    if not employee.user_id:
        return 0
    revoked = 0
    user_id = str(employee.user_id)
    for session in Session.objects.all().iterator():
        data = session.get_decoded()
        if str(data.get("_auth_user_id")) == user_id:
            session.delete()
            revoked += 1
    return revoked


@_administrator_required
@require_POST
def executive_action(request, pk):
    employee = get_object_or_404(
        Employee.objects.select_related("user"),
        pk=pk,
        role=Employee.Role.CALLING_EXECUTIVE,
    )
    token = request.POST.get("action_token", "")
    tokens = request.session.get("executive_action_tokens", [])
    if not token or token not in tokens:
        messages.error(request, "This action form has expired. Reload the employee list and try again.")
        return redirect("dashboard:calling-executives")
    tokens.remove(token)
    request.session["executive_action_tokens"] = tokens
    form = EmployeeAdministrativeActionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid employee action.")
        return redirect("dashboard:calling-executives")
    action = form.cleaned_data["action"]
    if action == "reset_password":
        if not employee.user_id:
            messages.error(request, "This employee has no linked login account.")
            return redirect("dashboard:calling-executives")
        if employee.user.is_staff or employee.user.is_superuser:
            messages.error(request, "An elevated Django account cannot be reset as an executive login.")
            return redirect("dashboard:calling-executives")
        with transaction.atomic():
            temporary_password = _new_temporary_password()
            user = employee.user
            user.set_password(temporary_password)
            user.save(update_fields=["password"])
            now = timezone.now()
            employee.must_change_password = True
            employee.password_reset_required = True
            employee.temporary_password_expires_at = now + timedelta(hours=24)
            employee.last_password_reset_at = now
            employee.password_change_count += 1
            employee.save(
                update_fields=[
                    "must_change_password",
                    "password_reset_required",
                    "temporary_password_expires_at",
                    "last_password_reset_at",
                    "password_change_count",
                    "updated_at",
                ]
            )
            PasswordSecurityEvent.objects.create(
                employee=employee,
                kind=PasswordSecurityEvent.Kind.PASSWORD_RESET,
                changed_by=PasswordSecurityEvent.ChangedBy.ADMINISTRATOR,
                actor=request.user,
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="executive_password_reset_by_admin",
                object_type=Employee._meta.label,
                object_id=str(employee.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            _notify_calling_admins(
                CallingAdminNotification.Kind.ACCOUNT_SECURITY,
                "Employee password reset",
                f"Administrator {request.user.get_username()} reset credentials for {employee.employee_id}.",
                employee,
            )
        _revoke_employee_sessions(employee)
        response = render(
            request,
            "admin_dashboard/temporary_credentials.html",
            {
                "section_title": "Temporary Staff Credentials",
                "employee": employee,
                "temporary_password": temporary_password,
            },
        )
        response["Cache-Control"] = "no-store, private"
        return response
    if action == "force_password_change":
        employee.must_change_password = True
        employee.password_reset_required = True
        employee.temporary_password_expires_at = None
        employee.save(
            update_fields=[
                "must_change_password",
                "password_reset_required",
                "temporary_password_expires_at",
                "updated_at",
            ]
        )
        event_kind = PasswordSecurityEvent.Kind.FORCED_CHANGE
        message = "A password change is now required at the employee's next login."
    elif action == "revoke_sessions":
        revoked = _revoke_employee_sessions(employee)
        event_kind = PasswordSecurityEvent.Kind.ACCOUNT_SECURITY
        message = f"{revoked} existing employee session(s) revoked."
    elif action == "delete":
        if not request.user.is_superuser:
            messages.error(request, "Permanent deletion requires a Django superuser.")
            return redirect("dashboard:calling-executives")
        if employee.user_id and (employee.user.is_staff or employee.user.is_superuser):
            messages.error(request, "Founder, administrator, and superuser accounts cannot be deleted.")
            return redirect("dashboard:calling-executives")
        if request.POST.get("confirm_delete") != employee.employee_id:
            messages.error(request, "Permanent deletion was not confirmed. Enter the employee ID exactly.")
            return redirect("dashboard:calling-executives")
        blocked_counts = {
            "call history": employee.lead_calls.count(),
            "client requests": employee.interested_requests.count(),
            "commissions": employee.commissions.count(),
        }
        blocked = {name: count for name, count in blocked_counts.items() if count}
        if blocked:
            detail = ", ".join(f"{count} {name}" for name, count in blocked.items())
            messages.error(
                request,
                f"Deletion blocked to preserve business history: {detail}. Archive this employee instead.",
            )
            return redirect("dashboard:calling-executives")
        employee.lead_assignments.all().delete()
        if employee.profile_picture:
            employee.profile_picture.delete(save=False)
        _revoke_employee_sessions(employee)
        user = employee.user
        employee.delete()
        if user:
            user.delete()
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="executive_permanently_deleted",
            object_type=Employee._meta.label,
            object_id=str(pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        messages.success(request, "Eligible employee account permanently deleted.")
        return redirect("dashboard:calling-executives")
    elif action == "restore":
        employee.status = Employee.Status.ACTIVE
        if employee.user_id:
            employee.user.is_active = True
            employee.user.save(update_fields=["is_active"])
        employee.save(update_fields=["status", "updated_at"])
        event_kind = PasswordSecurityEvent.Kind.ACCOUNT_REACTIVATED
        message = "Archived employee account restored and activated."
    else:
        status_by_action = {
            "activate": Employee.Status.ACTIVE,
            "suspend": Employee.Status.SUSPENDED,
            "archive": Employee.Status.ARCHIVED,
        }
        employee.status = status_by_action[action]
        if employee.user_id:
            employee.user.is_active = action == "activate"
            employee.user.save(update_fields=["is_active"])
        employee.save(update_fields=["status", "updated_at"])
        if action in ("suspend", "archive"):
            _revoke_employee_sessions(employee)
        if action == "activate":
            ExecutiveNotification.objects.create(
                employee=employee,
                title="Account activated",
                message="Your staff account has been activated by an administrator.",
            )
        event_kind = (
            PasswordSecurityEvent.Kind.ACCOUNT_SUSPENDED
            if action == "suspend"
            else (
                PasswordSecurityEvent.Kind.ACCOUNT_ARCHIVED
                if action == "archive"
                else PasswordSecurityEvent.Kind.ACCOUNT_REACTIVATED
            )
        )
        message = {
            "activate": "Employee account activated.",
            "suspend": "Employee account suspended.",
            "archive": "Employee account archived.",
        }[action]
    PasswordSecurityEvent.objects.create(
        employee=employee,
        kind=event_kind,
        changed_by=PasswordSecurityEvent.ChangedBy.ADMINISTRATOR,
        actor=request.user,
        ip_address=request.META.get("REMOTE_ADDR") or None,
    )
    if action != "force_password_change":
        _notify_calling_admins(
            CallingAdminNotification.Kind.ACCOUNT_SECURITY,
            "Employee account action",
            f"{request.user.get_username()} applied {action.replace('_', ' ')} to {employee.employee_id}.",
            employee,
        )
    AdminActivity.objects.create(
        user=request.user.get_username(),
        action=f"executive_{action}",
        object_type=Employee._meta.label,
        object_id=str(employee.pk),
        ip_address=request.META.get("REMOTE_ADDR") or None,
    )
    messages.success(request, message)
    return redirect("dashboard:calling-executives")


@_administrator_required
def executive_password_security(request):
    events = PasswordSecurityEvent.objects.filter(
        employee__role=Employee.Role.CALLING_EXECUTIVE
    ).select_related("employee", "actor")
    employee_id = request.GET.get("employee", "").strip()
    if employee_id:
        events = events.filter(employee__employee_id=employee_id)
    return render(
        request,
        "admin_dashboard/password_security.html",
        {
            "section_title": "Employee Password Security",
            "events": Paginator(events, 100).get_page(request.GET.get("page")),
            "employee_id": employee_id,
        },
    )


@_administrator_required
def calling_admin_notifications(request):
    notifications = CallingAdminNotification.objects.select_related("employee")
    unread_count = notifications.filter(read_at__isnull=True).count()
    return render(
        request,
        "admin_dashboard/calling_notifications.html",
        {
            "section_title": "Calling CRM Notifications",
            "notifications": Paginator(
                notifications, 50
            ).get_page(request.GET.get("page")),
            "unread_count": unread_count,
        },
    )


@_administrator_required
@require_POST
def mark_calling_admin_notification_read(request, pk):
    notification = get_object_or_404(CallingAdminNotification, pk=pk)
    if notification.read_at is None:
        notification.read_at = timezone.now()
        notification.save(update_fields=["read_at"])
    return redirect("dashboard:calling-notifications")


@_administrator_required
def executive_photo(request, pk):
    employee = get_object_or_404(
        Employee,
        pk=pk,
        role=Employee.Role.CALLING_EXECUTIVE,
    )
    if not employee.profile_picture:
        raise Http404
    image = employee.profile_picture.open("rb")
    header = image.read(12)
    image.seek(0)
    if header.startswith(b"\xff\xd8\xff"):
        content_type = "image/jpeg"
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        content_type = "image/png"
    elif header.startswith((b"GIF87a", b"GIF89a")):
        content_type = "image/gif"
    elif header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        content_type = "image/webp"
    else:
        image.close()
        raise Http404
    response = FileResponse(image, content_type=content_type)
    response["Content-Disposition"] = "inline"
    response["Cache-Control"] = "private, no-store"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def _read_lead_file(upload):
    if upload.size > MAX_IMPORT_BYTES:
        raise ValidationError("Upload must be no larger than 5 MB.")
    suffix = upload.name.rsplit(".", 1)[-1].casefold()
    if suffix == "csv":
        try:
            text = upload.read().decode("utf-8-sig")
            rows = list(csv.reader(io.StringIO(text)))
        except UnicodeDecodeError as error:
            raise ValidationError("CSV files must use UTF-8 encoding.") from error
        except csv.Error as error:
            raise ValidationError("The CSV file could not be parsed.") from error
    elif suffix == "xlsx":
        try:
            with ZipFile(upload) as archive:
                entries = archive.infolist()
                if len(entries) > 1000 or sum(entry.file_size for entry in entries) > 25 * 1024 * 1024:
                    raise ValidationError("The Excel workbook expands beyond the allowed size.")
            upload.seek(0)
            workbook = load_workbook(upload, read_only=True, data_only=True)
            try:
                sheet = workbook.active
                if sheet.max_column and sheet.max_column > MAX_IMPORT_COLUMNS:
                    raise ValidationError("The Excel file cannot have more than 30 columns.")
                rows = list(
                    sheet.iter_rows(
                        max_row=MAX_IMPORT_ROWS + 2,
                        max_col=MAX_IMPORT_COLUMNS,
                        values_only=True,
                    )
                )
            finally:
                workbook.close()
        except (
            InvalidFileException,
            BadZipFile,
            DefusedXmlException,
            OSError,
            KeyError,
            ValueError,
            ParseError,
            EOFError,
        ) as error:
            raise ValidationError("The Excel workbook could not be read.") from error
    else:
        raise ValidationError("Choose an .xlsx or .csv file.")
    if not rows:
        raise ValidationError("The file has no rows.")
    headers = [str(value or "").strip() for value in rows[0]]
    while headers and not headers[-1]:
        headers.pop()
    if not headers or len(headers) > MAX_IMPORT_COLUMNS:
        raise ValidationError("The file must have between 1 and 30 columns.")
    values = [
        [str(value).strip() if value is not None else "" for value in row[:len(headers)]]
        for row in rows[1:MAX_IMPORT_ROWS + 2]
    ]
    values = [row for row in values if any(value for value in row)]
    if len(values) > MAX_IMPORT_ROWS:
        raise ValidationError(f"Import no more than {MAX_IMPORT_ROWS} data rows at a time.")
    return headers, values


@_administrator_required
def lead_import(request):
    headers = []
    preview = []
    rows_json = ""
    filename = ""
    error = ""
    if request.method == "POST" and request.POST.get("action") == "preview":
        upload = request.FILES.get("file")
        try:
            if not upload:
                raise ValidationError("Choose a CSV or Excel file.")
            headers, preview = _read_lead_file(upload)
            filename = upload.name.replace("\\", "/").rsplit("/", 1)[-1][:255]
            rows_json = json.dumps([headers, preview], ensure_ascii=True)
            if len(rows_json) > 1_500_000:
                raise ValidationError("Preview data is too large; split this file into smaller imports.")
        except ValidationError as exception:
            error = str(exception)
    elif request.method == "POST" and request.POST.get("action") == "import":
        try:
            if request.POST.get("confirm_outreach_authorized") != "on":
                raise ValidationError(
                    "Confirm that your organization is authorized to contact these leads before importing."
                )
            payload = json.loads(request.POST.get("rows_json", ""))
            headers, values = payload
            if (
                not isinstance(headers, list)
                or not isinstance(values, list)
                or any(not isinstance(header, str) for header in headers)
                or len(values) > MAX_IMPORT_ROWS
                or len(headers) > MAX_IMPORT_COLUMNS
                or any(
                    not isinstance(row, list)
                    or len(row) > MAX_IMPORT_COLUMNS
                    or any(not isinstance(value, str) for value in row)
                    for row in values
                )
                or len(request.POST.get("rows_json", "")) > 1_500_000
            ):
                raise ValidationError("The preview data was invalid or has expired.")
            mappings = {
                field: request.POST.get(f"map_{field}", "")
                for field in IMPORT_FIELD_LABELS
            }
            if not mappings["client_name"] or not mappings["phone"]:
                raise ValidationError("Map both Client name and Phone number before importing.")
            if any(value and value not in headers for value in mappings.values()):
                raise ValidationError("A selected column is not part of this uploaded file.")
            positions = {header: index for index, header in enumerate(headers)}
            existing = Lead.objects.only("phone", "email").iterator()
            existing_phones = {
                "".join(character for character in lead.phone if character.isdigit())
                for lead in existing
            }
            existing_emails = {
                email.casefold()
                for email in Lead.objects.exclude(email="").values_list("email", flat=True)
            }
            imported_phones = set()
            imported_emails = set()
            existing_source_ids = {
                value.casefold()
                for value in Lead.objects.exclude(source_lead_id="")
                .values_list("source_lead_id", flat=True)
            }
            imported_source_ids = set()
            created = 0
            duplicates = 0
            invalid = 0
            with transaction.atomic():
                for row in values:
                    record = {
                        field: row[positions[column]].strip()
                        if column and positions[column] < len(row)
                        else ""
                        for field, column in mappings.items()
                    }
                    phone_digits = "".join(character for character in record["phone"] if character.isdigit())
                    email = record["email"].casefold()
                    source_id = record["source_lead_id"].strip().casefold()
                    if not record["client_name"] or len(phone_digits) < 7 or len(phone_digits) > 20:
                        invalid += 1
                        continue
                    if (
                        phone_digits in existing_phones
                        or phone_digits in imported_phones
                        or (source_id and (source_id in existing_source_ids or source_id in imported_source_ids))
                        or (email and (email in existing_emails or email in imported_emails))
                    ):
                        duplicates += 1
                        continue
                    lead = Lead(
                        source_lead_id=record["source_lead_id"][:40],
                        client_name=record["client_name"][:160],
                        business_name=record["business_name"][:160],
                        contact_person=record["contact_person"][:160],
                        phone=record["phone"][:32],
                        email=email[:254],
                        location=record["location"][:180],
                        category=record["category"][:120],
                        address=record["address"][:5000],
                        website_url=record["website_url"][:500],
                        notes=record["notes"][:5000],
                        outreach_authorized=True,
                        created_by=request.user,
                    )
                    try:
                        lead.full_clean()
                        lead.save()
                    except ValidationError:
                        invalid += 1
                        continue
                    existing_phones.add(phone_digits)
                    imported_phones.add(phone_digits)
                    if email:
                        existing_emails.add(email)
                        imported_emails.add(email)
                    if source_id:
                        existing_source_ids.add(source_id)
                        imported_source_ids.add(source_id)
                    created += 1
                LeadImport.objects.create(
                    uploaded_by=request.user,
                    filename=(request.POST.get("filename") or "lead-import").replace("\\", "/").rsplit("/", 1)[-1][:255],
                    created_count=created,
                    duplicate_count=duplicates,
                    invalid_count=invalid,
                )
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="lead_import",
                object_type=Lead._meta.label,
                object_id=str(created),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            return render(
                request,
                "admin_dashboard/lead_import.html",
                {
                    "section_title": "Import Leads",
                    "summary": {
                        "created": created,
                        "duplicates": duplicates,
                        "invalid": invalid,
                    },
                    "import_history": LeadImport.objects.select_related("uploaded_by")[:30],
                },
            )
        except (TypeError, ValueError, KeyError, AttributeError, ValidationError) as exception:
            error = str(exception) or "The file data could not be imported."
    return render(
        request,
        "admin_dashboard/lead_import.html",
        {
            "section_title": "Import Leads",
            "headers": headers,
            "preview": preview[:8],
            "rows_json": rows_json,
            "filename": filename,
            "field_labels": IMPORT_FIELD_LABELS.items(),
            "error": error,
            "import_history": LeadImport.objects.select_related("uploaded_by")[:30],
        },
    )


@_administrator_required
def lead_create(request):
    form = LeadCreateForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        lead = form.save(commit=False)
        lead.created_by = request.user
        lead.save()
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="lead_created",
            object_type=Lead._meta.label,
            object_id=str(lead.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        messages.success(request, f"Lead {lead.lead_id} created.")
        return redirect("dashboard:calling-executives")
    return render(
        request,
        "admin_dashboard/lead_create.html",
        {"section_title": "Create Lead", "form": form},
    )


@_administrator_required
@require_POST
def assign_leads(request):
    form = LeadAssignmentForm(request.POST)
    selected_ids = request.POST.getlist("lead_ids")
    if not form.is_valid() or not selected_ids:
        messages.error(request, "Select a valid executive and at least one lead.")
        return redirect("dashboard:calling-executives")
    employee = form.cleaned_data["executive"]
    assigned_at = timezone.now()
    with transaction.atomic():
        leads = list(
            Lead.objects.select_for_update().filter(pk__in=selected_ids)
        )
        if not leads or any(
            lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED)
            for lead in leads
        ):
            messages.error(
                request,
                "No leads were assigned. Select existing leads that are eligible for outreach.",
            )
            return redirect("dashboard:calling-executives")
        Lead.objects.filter(pk__in=[lead.pk for lead in leads]).update(
            assigned_employee=employee,
            assigned_at=assigned_at,
            outreach_authorized=True,
            updated_at=assigned_at,
        )
        LeadAssignment.objects.bulk_create(
            [
                LeadAssignment(
                    lead=lead,
                    employee=employee,
                    assigned_by=request.user,
                    assigned_at=assigned_at,
                )
                for lead in leads
            ]
        )
        ExecutiveNotification.objects.bulk_create(
            [
                ExecutiveNotification(
                    employee=employee,
                    title="New lead assignment",
                    message=f"{lead.lead_id} · {lead.client_name} has been assigned to you.",
                )
                for lead in leads
            ]
        )
    AdminActivity.objects.create(
        user=request.user.get_username(),
        action="leads_assigned",
        object_type=Lead._meta.label,
        object_id=",".join(str(lead.pk) for lead in leads[:50]),
        ip_address=request.META.get("REMOTE_ADDR") or None,
    )
    messages.success(request, f"{len(leads)} lead(s) assigned to {employee.name}.")
    return redirect("dashboard:calling-executives")


@_administrator_required
def interested_requests(request):
    items = InterestedClientRequest.objects.select_related(
        "lead", "executive", "enquiry", "client", "project"
    )
    status = request.GET.get("status", "")
    if status in InterestedClientRequest.Status.values:
        items = items.filter(status=status)
    return render(
        request,
        "admin_dashboard/interested_requests.html",
        {"section_title": "Interested Client Requests", "items": items},
    )


@_administrator_required
def review_interested_request(request, pk):
    item_query = InterestedClientRequest.objects.select_related(
        "lead", "executive", "enquiry"
    )
    if request.method == "POST":
        with transaction.atomic():
            item = get_object_or_404(
                item_query.select_for_update(),
                pk=pk,
            )
            previous_status = item.status
            form = InterestedRequestReviewForm(request.POST, instance=item)
            if form.is_valid():
                item = form.save(commit=False)
                if item.status == InterestedClientRequest.Status.APPROVED:
                    item.reviewed_by = request.user
                    item.reviewed_at = timezone.now()
                    if item.enquiry:
                        item.enquiry.status = Enquiry.Status.ACCEPTED
                        item.enquiry.save(update_fields=["status", "updated_at"])
                    client = Client.objects.filter(email__iexact=item.email).exclude(email="").first()
                    if client is None and item.contact_number:
                        client = Client.objects.filter(phone=item.contact_number).first()
                    if client is None:
                        client = Client.objects.create(
                            name=item.client_name[:160],
                            company=item.business_name[:160],
                            email=item.email,
                            phone=item.contact_number[:32],
                            address=item.location,
                            status=Client.Status.PROSPECT,
                            requirements=item.project_requirements,
                            notes=item.additional_notes,
                        )
                    project = Project.objects.filter(source_enquiry=item.enquiry).first() if item.enquiry else None
                    if project is None:
                        service = item.service.casefold()
                        if any(word in service for word in ("security", "audit", "vapt", "cyber")):
                            category = Project.ServiceCategory.CYBER_SECURITY
                        elif "market" in service:
                            category = Project.ServiceCategory.DIGITAL_MARKETING
                        elif any(word in service for word in ("host", "maint")):
                            category = Project.ServiceCategory.HOSTING
                        else:
                            category = Project.ServiceCategory.WEBSITE_DEVELOPMENT
                        project = Project.objects.create(
                            client=client,
                            source_enquiry=item.enquiry,
                            name=f"{item.service} · {item.business_name or item.client_name}"[:180],
                            requirements=item.project_requirements,
                            service_category=category,
                            budget=item.approved_quote,
                            status=Project.Status.PENDING,
                        )
                    item.client = client
                    item.project = project
                    item.lead.status = Lead.Status.CONVERTED
                    item.lead.next_follow_up = None
                    item.lead.save(update_fields=["status", "next_follow_up", "updated_at"])
                elif item.status == InterestedClientRequest.Status.REJECTED:
                    item.reviewed_by = request.user
                    item.reviewed_at = timezone.now()
                    if item.enquiry:
                        item.enquiry.status = Enquiry.Status.REJECTED
                        item.enquiry.save(update_fields=["status", "updated_at"])
                item.save()
                if item.status != previous_status:
                    status_text = "approved" if item.status == InterestedClientRequest.Status.APPROVED else "rejected"
                    ExecutiveNotification.objects.create(
                        employee=item.executive,
                        title=f"Client request {status_text}",
                        message=f"Your request for {item.client_name} has been {status_text}.",
                    )
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="calling_request_reviewed",
                    object_type=InterestedClientRequest._meta.label,
                    object_id=str(item.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                messages.success(request, "Client request review saved.")
                return redirect("dashboard:calling-interested-requests")
    else:
        item = get_object_or_404(item_query, pk=pk)
        form = InterestedRequestReviewForm(instance=item)
    return render(
        request,
        "admin_dashboard/interested_request_review.html",
        {"section_title": "Review Interested Client", "item": item, "form": form},
    )


@_administrator_required
def commission_management(request):
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "rule":
            form = CommissionRuleForm(request.POST)
            if form.is_valid():
                rule = form.save(commit=False)
                rule.created_by = request.user
                rule.save()
                messages.success(request, "Commission rule saved.")
                return redirect("dashboard:calling-commissions")
        elif action == "generate":
            generated = 0
            payments = Payment.objects.select_for_update().select_related(
                "invoice__project__source_enquiry__calling_request__executive"
            ).filter(invoice__project__isnull=False)
            with transaction.atomic():
                for payment in payments:
                    project = Project.objects.select_for_update().get(
                        pk=payment.invoice.project_id
                    )
                    enquiry = project.source_enquiry
                    client_request = getattr(enquiry, "calling_request", None) if enquiry else None
                    if (
                        not client_request
                        or not payment.verified
                        or client_request.status != InterestedClientRequest.Status.APPROVED
                        or ExecutiveCommission.objects.filter(payment=payment).exists()
                    ):
                        continue
                    employee = client_request.executive
                    rule = (
                        CommissionRule.objects.filter(is_active=True)
                        .filter(Q(employee=employee) | Q(employee__isnull=True))
                        .filter(Q(project=project) | Q(project__isnull=True))
                        .annotate(
                            specificity=Case(
                                When(project=project, then=Value(2)),
                                When(employee=employee, then=Value(1)),
                                default=Value(0),
                                output_field=IntegerField(),
                            )
                        )
                        .order_by("-specificity", "-created_at")
                        .first()
                    )
                    if rule:
                        if rule.kind == CommissionRule.Kind.FIXED:
                            if ExecutiveCommission.objects.filter(
                                project=project, rule=rule
                            ).exists():
                                continue
                            amount = rule.fixed_amount
                            applied_rate = rule.fixed_amount
                        else:
                            amount = (payment.amount * rule.percentage / Decimal("100")).quantize(Decimal("0.01"))
                            applied_rate = rule.percentage
                    elif employee.commission_rate:
                        rule = None
                        applied_rate = employee.commission_rate
                        amount = (payment.amount * applied_rate / Decimal("100")).quantize(Decimal("0.01"))
                    else:
                        continue
                    ExecutiveCommission.objects.create(
                        executive=employee,
                        project=project,
                        payment=payment,
                        rule=rule,
                        eligible_amount=payment.amount,
                        applied_rate=applied_rate,
                        amount=amount,
                    )
                    generated += 1
            messages.success(request, f"Calculated {generated} commission record(s) for recorded payments.")
            return redirect("dashboard:calling-commissions")
        elif action in ("review", "approve", "reject", "pay"):
            commission = get_object_or_404(ExecutiveCommission, pk=request.POST.get("commission_id"))
            if action == "review" and commission.status == ExecutiveCommission.Status.PENDING:
                commission.status = ExecutiveCommission.Status.UNDER_REVIEW
                commission.save(update_fields=["status"])
                title = "Commission under review"
                message = f"Commission for {commission.project.name} is under review."
            elif action == "approve" and commission.status in (
                ExecutiveCommission.Status.PENDING,
                ExecutiveCommission.Status.UNDER_REVIEW,
            ):
                commission.status = ExecutiveCommission.Status.APPROVED
                commission.approved_by = request.user
                commission.save(update_fields=["status", "approved_by"])
                title = "Commission approved"
                message = f"Commission for {commission.project.name} has been approved."
            elif action == "reject" and commission.status in (
                ExecutiveCommission.Status.PENDING,
                ExecutiveCommission.Status.UNDER_REVIEW,
            ):
                commission.status = ExecutiveCommission.Status.REJECTED
                commission.approved_by = request.user
                commission.save(update_fields=["status", "approved_by"])
                title = "Commission rejected"
                message = f"Commission for {commission.project.name} has been rejected."
            elif action == "pay" and commission.status == ExecutiveCommission.Status.APPROVED:
                commission.status = ExecutiveCommission.Status.PAID
                commission.payment_reference = request.POST.get("payment_reference", "").strip()[:120]
                commission.paid_at = timezone.now()
                commission.save(update_fields=["status", "payment_reference", "paid_at"])
                title = "Commission paid"
                message = f"Commission for {commission.project.name} has been marked paid."
            else:
                messages.error(request, "This commission status cannot be changed by that action.")
                return redirect("dashboard:calling-commissions")
            ExecutiveNotification.objects.create(
                employee=commission.executive, title=title, message=message
            )
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="commission_" + action,
                object_type=ExecutiveCommission._meta.label,
                object_id=str(commission.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            messages.success(request, message)
            return redirect("dashboard:calling-commissions")
    else:
        form = CommissionRuleForm()
    commissions = ExecutiveCommission.objects.select_related(
        "executive", "project", "payment", "rule"
    )
    return render(
        request,
        "admin_dashboard/commissions.html",
        {"section_title": "Executive Commissions", "commissions": commissions, "form": form},
    )


@_administrator_required
def reports(request):
    period = request.GET.get("period", "day")
    today = timezone.localdate()
    if period == "week":
        start, end = today - timedelta(days=today.weekday()), today
    elif period == "month":
        start, end = today.replace(day=1), today
    elif period == "custom":
        try:
            start = date.fromisoformat(request.GET.get("start_date", ""))
            end = date.fromisoformat(request.GET.get("end_date", ""))
            if start > end or end > today:
                raise ValueError
        except ValueError:
            messages.error(request, "Choose a valid date range ending today or earlier.")
            period = "day"
            start = end = today
    else:
        period = "day"
        start = end = today
    employee_id = request.GET.get("employee", "").strip()
    employee = None
    employees = Employee.objects.filter(
        role=Employee.Role.CALLING_EXECUTIVE
    ).order_by("employee_id")
    if employee_id:
        employee = get_object_or_404(
            Employee,
            employee_id=employee_id,
            role=Employee.Role.CALLING_EXECUTIVE,
        )
    calls = LeadCall.objects.filter(called_at__date__range=(start, end))
    leads = LeadAssignment.objects.filter(assigned_at__date__range=(start, end))
    requests = InterestedClientRequest.objects.filter(
        status=InterestedClientRequest.Status.APPROVED,
        reviewed_at__date__range=(start, end),
    )
    commissions = ExecutiveCommission.objects.filter(
        created_at__date__range=(start, end)
    )
    payments = Payment.objects.filter(
        verified=True,
        received_at__range=(start, end),
        invoice__project__source_enquiry__calling_request__isnull=False,
    )
    if employee:
        calls = calls.filter(employee=employee)
        leads = leads.filter(employee=employee)
        requests = requests.filter(executive=employee)
        commissions = commissions.filter(executive=employee)
        payments = payments.filter(
            invoice__project__source_enquiry__calling_request__executive=employee
        )
    conversions = requests.count()
    context = {
        "section_title": "Calling Reports",
        "period": period,
        "start": start,
        "end": end,
        "employees": employees,
        "selected_employee": employee,
        "start_date": start.isoformat(),
        "end_date": end.isoformat(),
        "leads": leads.count(),
        "attempted": calls.count(),
        "completed": calls.filter(outcome__in=COMPLETED_CALL_OUTCOMES).count(),
        "interested": calls.filter(outcome=Lead.Status.INTERESTED).count(),
        "follow_ups": calls.filter(
            outcome__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER)
        ).count(),
        "conversions": conversions,
        "conversion_rate": (
            conversions * 100 / calls.count() if calls.exists() else 0
        ),
        "revenue": payments.aggregate(value=Sum("amount"))["value"] or Decimal("0.00"),
        "commission_total": commissions.aggregate(value=Sum("amount"))["value"] or Decimal("0.00"),
    }
    return render(request, "admin_dashboard/calling_reports.html", context)


def _safe_spreadsheet_value(value):
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@_administrator_required
def report_export(request):
    period = request.GET.get("period", "")
    if period not in ("day", "week", "month", "custom"):
        raise Http404
    today = timezone.localdate()
    if period == "day":
        start = end = today
    elif period == "week":
        start, end = today - timedelta(days=today.weekday()), today
    elif period == "month":
        start, end = today.replace(day=1), today
    else:
        try:
            start = date.fromisoformat(request.GET.get("start_date", ""))
            end = date.fromisoformat(request.GET.get("end_date", ""))
            if start > end or end > today:
                raise ValueError
        except ValueError as error:
            raise Http404("Invalid report date range.") from error
    employee_id = request.GET.get("employee", "").strip()
    calls = LeadCall.objects.filter(
        called_at__date__range=(start, end)
    ).select_related("employee", "lead")
    if employee_id:
        calls = calls.filter(employee__employee_id=employee_id)
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Calling report"
    sheet.append(["Date", "Executive", "Lead", "Call outcome", "Call notes", "Duration (seconds)", "Follow-up"])
    for call in calls:
        sheet.append([
            call.called_at.isoformat(),
            _safe_spreadsheet_value(call.employee.name),
            _safe_spreadsheet_value(call.lead.lead_id),
            _safe_spreadsheet_value(call.get_outcome_display()),
            _safe_spreadsheet_value(call.notes),
            call.duration_seconds,
            call.next_follow_up.isoformat() if call.next_follow_up else "",
        ])
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    response = HttpResponse(
        output.getvalue(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = f'attachment; filename="calling-report-{period}-{today.isoformat()}.xlsx"'
    return response


@_administrator_required
@require_POST
def send_announcement(request):
    title = request.POST.get("title", "").strip()
    message = request.POST.get("message", "").strip()
    if not title or not message or len(title) > 160 or len(message) > 1000:
        messages.error(request, "Enter an announcement title and message within the limits.")
    else:
        active = Employee.objects.filter(
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
            user__is_active=True,
        )
        ExecutiveNotification.objects.bulk_create(
            [ExecutiveNotification(employee=employee, title=title, message=message) for employee in active]
        )
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="executive_announcement",
            object_type=ExecutiveNotification._meta.label,
            object_id=title[:80],
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        messages.success(request, "Announcement delivered to active calling executives.")
    return redirect("dashboard:calling-executives")


@_executive_page
@require_POST
def mark_notification_read(request, pk):
    notification = get_object_or_404(
        ExecutiveNotification,
        pk=pk,
        employee=request.crm_employee,
    )
    notification.read_at = timezone.now()
    notification.save(update_fields=["read_at"])
    return redirect("crm:notifications")


@_administrator_required
def lead_template_download(request):
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Leads"
    sheet.append(list(IMPORT_FIELD_LABELS.values()))
    sheet.append([
        "SRC-001",
        "Example Client",
        "Example Business",
        "Asha Sharma",
        "+91 9876543210",
        "client@example.com",
        "Gwalior",
        "Retail",
        "Example address",
        "https://example.com",
        "Ask for the decision maker",
    ])
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    response = HttpResponse(
        output.getvalue(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = 'attachment; filename="cybershield-leads-template.xlsx"'
    return response
