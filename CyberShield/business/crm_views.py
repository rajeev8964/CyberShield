import csv
import hashlib
import hmac
import io
import json
import secrets
from datetime import timedelta
from decimal import Decimal
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model, login, logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm, PasswordResetForm
from django.contrib.admin.views.decorators import staff_member_required
from django.core.exceptions import ValidationError
from django.core.mail import BadHeaderError
from smtplib import SMTPException
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q, Sum
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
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
    ExecutiveForm,
    ExecutiveProfileForm,
    InterestedClientRequestForm,
    InterestedRequestReviewForm,
    LeadAssignmentForm,
    LeadCallForm,
    employee_for_user,
)
from .models import (
    AdminActivity,
    Client,
    CommissionRule,
    Employee,
    Enquiry,
    ExecutiveCommission,
    ExecutiveNotification,
    InterestedClientRequest,
    Lead,
    LeadAssignment,
    LeadCall,
    Payment,
    Project,
)


IMPORT_FIELD_LABELS = {
    "source_lead_id": "Lead ID",
    "client_name": "Client name",
    "business_name": "Business name",
    "phone": "Phone number",
    "email": "Email",
    "location": "Location",
    "category": "Business category",
    "website_url": "Existing website URL",
    "notes": "Additional notes",
}
MAX_IMPORT_BYTES = 5 * 1024 * 1024
MAX_IMPORT_ROWS = 500
MAX_IMPORT_COLUMNS = 30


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
        return redirect("crm:dashboard")
    error = ""
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        password = request.POST.get("password", "")
        throttled = _take_staff_login_attempt(request, username)
        user = None
        if not throttled and username and password:
            User = get_user_model()
            candidate = None
            if "@" in username:
                candidates = User._default_manager.filter(email__iexact=username)
                if candidates.count() == 1:
                    candidate = candidates.first()
            if candidate is None:
                candidate = User._default_manager.filter(
                    **{f"{User.USERNAME_FIELD}__iexact": username}
                ).first()
            if candidate and candidate.check_password(password) and _is_executive_login_user(candidate):
                user = candidate
        if user:
            _clear_staff_login_attempts(request, username)
            login(request, user)
            AdminActivity.objects.create(
                user=user.get_username(),
                action="executive_login",
                object_type="calling_executive",
                object_id=str(user.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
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
            else "The employee ID/email or password is not correct."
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
    form = PasswordResetForm(request.POST or None)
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


def _executive_page(view):
    @login_required(login_url="/staff/login/")
    def wrapped(request, *args, **kwargs):
        employee = employee_for_user(request.user)
        if employee is None:
            logout(request)
            return render(request, "403.html", status=403)
        request.crm_employee = employee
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
    completed_calls = calls.exclude(
        outcome__in=(Lead.Status.NOT_REACHABLE, Lead.Status.WRONG_NUMBER)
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
            status=Lead.Status.FOLLOW_UP,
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
        "overdue_followups": assigned.filter(
            status=Lead.Status.FOLLOW_UP,
            next_follow_up__isnull=False,
            next_follow_up__lte=timezone.now(),
        )[:8],
        "upcoming_followups": assigned.filter(
            status=Lead.Status.FOLLOW_UP,
            next_follow_up__isnull=False,
            next_follow_up__gt=timezone.now(),
        )[:8],
    }
    return render(request, "crm/dashboard.html", context)


@_executive_page
def lead_call(request, pk):
    employee = request.crm_employee
    lead = get_object_or_404(Lead, pk=pk, assigned_employee=employee)
    if lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED):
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
                if locked_lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED):
                    return render(request, "403.html", status=403)
                call = form.save(commit=False)
                call.lead = locked_lead
                call.employee = employee
                call.called_at = timezone.now()
                call.save()
                locked_lead.status = call.outcome
                locked_lead.next_follow_up = (
                    call.next_follow_up
                    if call.outcome == Lead.Status.FOLLOW_UP
                    else None
                )
                locked_lead.save(
                    update_fields=["status", "next_follow_up", "updated_at"]
                )
                if call.outcome == Lead.Status.FOLLOW_UP and call.next_follow_up:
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
    if lead.status in (Lead.Status.DO_NOT_CALL, Lead.Status.CONVERTED):
        return render(request, "403.html", status=403)
    if request.method == "POST":
        form = InterestedClientRequestForm(request.POST)
        if form.is_valid():
            if InterestedClientRequest.objects.filter(
                lead=lead, service__iexact=form.cleaned_data["service"],
                status__in=(InterestedClientRequest.Status.PENDING, InterestedClientRequest.Status.APPROVED),
            ).exists():
                messages.error(request, "A current request for this lead and service already exists.")
                return redirect("crm:dashboard")
            with transaction.atomic():
                item = form.save(commit=False)
                item.lead = lead
                item.executive = employee
                item.save()
                details = (
                    f"Calling executive request. Website type: {item.get_website_type_display()}. "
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
    user = request.user
    profile_form = ExecutiveProfileForm(instance=employee)
    if request.method == "POST":
        action = request.POST.get("action", "profile")
        if action == "password":
            password_form = PasswordChangeForm(user, request.POST)
            if password_form.is_valid():
                user = password_form.save()
                update_session_auth_hash(request, user)
                messages.success(request, "Your password was changed.")
                return redirect("crm:profile")
        else:
            profile_form = ExecutiveProfileForm(request.POST, instance=employee)
            password_form = PasswordChangeForm(user)
            if profile_form.is_valid():
                employee.name = profile_form.cleaned_data["name"]
                employee.email = profile_form.cleaned_data["email"]
                employee.phone = profile_form.cleaned_data["phone"]
                employee.save(update_fields=["name", "email", "phone", "updated_at"])
                user.email = employee.email
                names = employee.name.split(maxsplit=1)
                user.first_name = names[0]
                user.last_name = names[1] if len(names) > 1 else ""
                user.save(update_fields=["email", "first_name", "last_name"])
                messages.success(request, "Profile updated.")
                return redirect("crm:profile")
    else:
        profile_form = ExecutiveProfileForm(instance=employee)
        password_form = PasswordChangeForm(user)
    return render(
        request,
        "crm/profile.html",
        {"employee": employee, "profile_form": profile_form, "password_form": password_form},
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
    ).select_related("user").annotate(lead_count=Count("calling_leads"))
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
            "assignment_form": LeadAssignmentForm(),
            "leads_to_assign": lead_page,
            "lead_page": lead_page,
            "lead_search": lead_search,
        },
    )


@_administrator_required
def executive_edit(request, pk=None):
    employee = get_object_or_404(
        Employee.objects.select_related("user"),
        pk=pk,
        role=Employee.Role.CALLING_EXECUTIVE,
    ) if pk else None
    if request.method == "POST":
        form = ExecutiveForm(request.POST, instance=employee)
        if form.is_valid():
            User = get_user_model()
            with transaction.atomic():
                current = form.save(commit=False)
                if not employee:
                    if User._default_manager.filter(
                        **{f"{User.USERNAME_FIELD}__iexact": current.employee_id}
                    ).exists():
                        form.add_error("employee_id", "This employee ID is already a user login.")
                        return render(
                            request,
                            "admin_dashboard/executive_form.html",
                            {"section_title": "Add Calling Executive", "form": form},
                        )
                    if User._default_manager.filter(email__iexact=current.email).exists():
                        form.add_error("email", "This email address is already associated with a login.")
                        return render(
                            request,
                            "admin_dashboard/executive_form.html",
                            {"section_title": "Add Calling Executive", "form": form},
                        )
                    user = User(
                        username=current.employee_id,
                        email=current.email,
                        is_active=current.status == Employee.Status.ACTIVE,
                        is_staff=False,
                        is_superuser=False,
                    )
                    names = current.name.split(maxsplit=1)
                    user.first_name = names[0]
                    user.last_name = names[1] if len(names) > 1 else ""
                    user.set_password(secrets.token_urlsafe(48))
                    user.save()
                    current.role = Employee.Role.CALLING_EXECUTIVE
                    current.user = user
                    current.department = "Calling"
                    current.designation = "Calling Executive"
                else:
                    current.user.username = current.employee_id
                    current.user.email = current.email
                    current.user.is_active = current.status == Employee.Status.ACTIVE
                    names = current.name.split(maxsplit=1)
                    current.user.first_name = names[0]
                    current.user.last_name = names[1] if len(names) > 1 else ""
                    current.user.save(
                        update_fields=[
                            "username",
                            "email",
                            "is_active",
                            "first_name",
                            "last_name",
                        ]
                    )
                current.save()
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="executive_created" if not employee else "executive_updated",
                object_type=Employee._meta.label,
                object_id=str(current.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            if not employee and current.status == Employee.Status.ACTIVE:
                reset_form = ExecutivePasswordResetForm({"email": current.email})
                sent = reset_form.is_valid()
                if sent:
                    try:
                        reset_form.save(
                            request=request,
                            use_https=request.is_secure(),
                            email_template_name="crm/password_reset_email.html",
                            subject_template_name="crm/password_reset_subject.txt",
                            from_email=settings.DEFAULT_FROM_EMAIL,
                        )
                    except (BadHeaderError, OSError, SMTPException):
                        messages.warning(
                            request,
                            "Executive account was created, but the invitation email could not be sent.",
                        )
                    else:
                        messages.success(
                            request, "Executive account created; password setup invitation sent."
                        )
                else:
                    messages.success(request, "Executive account created.")
            else:
                messages.success(request, "Executive account details saved.")
            return redirect("dashboard:calling-executives")
    else:
        form = ExecutiveForm(instance=employee)
    return render(
        request,
        "admin_dashboard/executive_form.html",
        {"section_title": "Edit Calling Executive" if employee else "Add Calling Executive", "form": form},
    )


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
    error = ""
    if request.method == "POST" and request.POST.get("action") == "preview":
        upload = request.FILES.get("file")
        try:
            if not upload:
                raise ValidationError("Choose a CSV or Excel file.")
            headers, preview = _read_lead_file(upload)
            rows_json = json.dumps([headers, preview], ensure_ascii=True)
            if len(rows_json) > 1_500_000:
                raise ValidationError("Preview data is too large; split this file into smaller imports.")
        except ValidationError as exception:
            error = str(exception)
    elif request.method == "POST" and request.POST.get("action") == "import":
        try:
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
                        phone=record["phone"][:32],
                        email=email[:254],
                        location=record["location"][:180],
                        category=record["category"][:120],
                        website_url=record["website_url"][:500],
                        notes=record["notes"][:5000],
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
                {"section_title": "Import Leads", "summary": {"created": created, "duplicates": duplicates, "invalid": invalid}},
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
            "field_labels": IMPORT_FIELD_LABELS.items(),
            "error": error,
        },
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
    leads = list(Lead.objects.filter(pk__in=selected_ids))
    assigned_at = timezone.now()
    with transaction.atomic():
        Lead.objects.filter(pk__in=[lead.pk for lead in leads]).update(
            assigned_employee=employee,
            assigned_at=assigned_at,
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
                    rule = CommissionRule.objects.filter(is_active=True).order_by("-created_at").first()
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
        elif action in ("approve", "pay"):
            commission = get_object_or_404(ExecutiveCommission, pk=request.POST.get("commission_id"))
            if action == "approve" and commission.status == ExecutiveCommission.Status.PENDING:
                commission.status = ExecutiveCommission.Status.APPROVED
                commission.approved_by = request.user
                commission.save(update_fields=["status", "approved_by"])
                title = "Commission approved"
                message = f"Commission for {commission.project.name} has been approved."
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
        start = today - timedelta(days=today.weekday())
    elif period == "month":
        start = today.replace(day=1)
    else:
        period = "day"
        start = today
    calls = LeadCall.objects.filter(called_at__date__gte=start)
    leads = LeadAssignment.objects.filter(assigned_at__date__gte=start)
    commissions = ExecutiveCommission.objects.filter(created_at__date__gte=start)
    context = {
        "section_title": "Calling Reports",
        "period": period,
        "start": start,
        "leads": leads.count(),
        "attempted": calls.count(),
        "completed": calls.exclude(outcome__in=(Lead.Status.NOT_REACHABLE, Lead.Status.WRONG_NUMBER)).count(),
        "interested": calls.filter(outcome=Lead.Status.INTERESTED).count(),
        "follow_ups": calls.filter(outcome=Lead.Status.FOLLOW_UP).count(),
        "conversions": InterestedClientRequest.objects.filter(
            status=InterestedClientRequest.Status.APPROVED,
            reviewed_at__date__gte=start,
        ).count(),
        "conversion_rate": (
            InterestedClientRequest.objects.filter(
                status=InterestedClientRequest.Status.APPROVED,
                reviewed_at__date__gte=start,
            ).count() * 100 / calls.count()
            if calls.exists() else 0
        ),
        "revenue": Payment.objects.filter(
            verified=True,
            received_at__gte=start,
            invoice__project__source_enquiry__calling_request__isnull=False,
        ).aggregate(value=Sum("amount"))["value"] or Decimal("0.00"),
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
    if request.GET.get("period") not in ("day", "week", "month"):
        raise Http404
    period = request.GET["period"]
    today = timezone.localdate()
    start = today if period == "day" else today - timedelta(days=today.weekday()) if period == "week" else today.replace(day=1)
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Calling report"
    sheet.append(["Date", "Executive", "Lead", "Call outcome", "Call notes", "Duration (seconds)", "Follow-up"])
    for call in LeadCall.objects.filter(called_at__date__gte=start).select_related("employee", "lead"):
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
    return redirect("crm:dashboard")


@_administrator_required
def lead_template_download(request):
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Leads"
    sheet.append(list(IMPORT_FIELD_LABELS.values()))
    sheet.append(["SRC-001", "Example Client", "Example Business", "+91 9876543210", "client@example.com", "Gwalior", "Retail", "https://example.com", "Ask for the decision maker"])
    output = io.BytesIO()
    workbook.save(output)
    output.seek(0)
    response = HttpResponse(
        output.getvalue(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = 'attachment; filename="cybershield-leads-template.xlsx"'
    return response
