from datetime import timedelta
from smtplib import SMTPException
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import permission_required
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import Count, Q, Sum
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from admin_security.email_backend import EmailDeliveryError
from admin_security.models import SecurityPolicy
from admin_security.security_forms import SecurityPolicyForm

from .forms import (
    ClientFeedbackDashboardForm,
    ClientDashboardForm,
    EnquiryDashboardForm,
    ProjectDashboardForm,
    ProjectDocumentDashboardForm,
)
from .models import (
    AdminActivity,
    Client,
    ClientFeedback,
    Employee,
    EmployeeTask,
    Enquiry,
    ExecutiveNotification,
    Expense,
    Invoice,
    Payment,
    Project,
    ProjectDocument,
    SecurityReport,
)


def _dashboard_permissions(view):
    view = permission_required(
        "business.view_client", raise_exception=True
    )(view)
    view = permission_required(
        "business.view_enquiry", raise_exception=True
    )(view)
    view = permission_required(
        "business.view_project", raise_exception=True
    )(view)
    view = staff_member_required(login_url=settings.LOGIN_URL)(view)
    return view


def _dashboard_context(request):
    today = timezone.localdate()
    thirty_days = today + timedelta(days=30)
    user = request.user
    requested_year = request.GET.get("year", "").strip()
    try:
        selected_year = int(requested_year)
    except (TypeError, ValueError):
        selected_year = today.year
    if selected_year < 2000 or selected_year > today.year:
        selected_year = today.year

    can_view_clients = user.has_perm("business.view_client")
    can_view_enquiries = user.has_perm("business.view_enquiry")
    can_view_projects = user.has_perm("business.view_project")
    can_view_finance = (
        user.has_perm("business.view_invoice")
        and user.has_perm("business.view_payment")
    )
    can_view_expenses = user.has_perm("business.view_expense")
    can_view_tasks = user.has_perm("business.view_employeetask")
    can_view_feedback = user.has_perm("business.view_clientfeedback")
    can_view_activity = user.has_perm("business.view_adminactivity")

    counts = {}
    nav_counts = {}
    if can_view_clients:
        counts.update(
            clients=Client.objects.count(),
            active_clients=Client.objects.filter(status=Client.Status.ACTIVE).count(),
        )
    if can_view_enquiries:
        new_requests = Enquiry.objects.filter(status=Enquiry.Status.NEW).count()
        counts.update(
            new_requests=new_requests,
            new_enquiries=Enquiry.objects.filter(
                status=Enquiry.Status.NEW,
                request_type=Enquiry.RequestType.GENERAL,
            ).count(),
            enquiries=Enquiry.objects.count(),
        )
        if new_requests:
            nav_counts["requests"] = new_requests
        if counts["new_enquiries"]:
            nav_counts["enquiries"] = counts["new_enquiries"]
    if can_view_projects:
        counts.update(
            new_projects=Project.objects.filter(status=Project.Status.PENDING).count(),
            pending_projects=Project.objects.filter(status=Project.Status.PENDING).count(),
            active_projects=Project.objects.filter(status=Project.Status.ACTIVE).count(),
            in_progress_projects=Project.objects.filter(
                status=Project.Status.IN_PROGRESS
            ).count(),
            completed_projects=Project.objects.filter(
                status=Project.Status.COMPLETED
            ).count(),
            on_hold_projects=Project.objects.filter(
                status=Project.Status.ON_HOLD
            ).count(),
            upcoming_deadlines=Project.objects.filter(
                deadline__gte=today,
                deadline__lte=thirty_days,
            ).exclude(status=Project.Status.COMPLETED).count(),
        )
    if can_view_finance:
        counts.update(
            total_revenue=Payment.objects.aggregate(total=Sum("amount"))["total"] or 0,
            pending_payments=sum(
                (
                    invoice.balance_due
                    for invoice in Invoice.objects.prefetch_related("payments")
                ),
                start=0,
            ),
        )
    if can_view_expenses:
        counts["total_expenses"] = (
            Expense.objects.aggregate(total=Sum("amount"))["total"] or 0
        )
    if can_view_finance and can_view_expenses:
        counts["net_recorded_profit"] = (
            counts["total_revenue"] - counts["total_expenses"]
        )
    if can_view_tasks:
        counts["pending_tasks"] = EmployeeTask.objects.exclude(
            status=EmployeeTask.Status.DONE
        ).count()
        if counts["pending_tasks"]:
            nav_counts["tasks"] = counts["pending_tasks"]
    if can_view_feedback:
        counts["pending_feedback"] = ClientFeedback.objects.filter(
            status=ClientFeedback.Status.PENDING
        ).count()
        if counts["pending_feedback"]:
            nav_counts["feedback"] = counts["pending_feedback"]

    chart_data = {
        "months": ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                   "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
    }
    if can_view_finance:
        revenue_by_month = [0] * 12
        monthly_revenue = (
            Payment.objects.filter(received_at__year=selected_year)
            .values("received_at__month")
            .annotate(total=Sum("amount"))
            .order_by("received_at__month")
        )
        for row in monthly_revenue:
            revenue_by_month[row["received_at__month"] - 1] = float(row["total"])
        chart_data["revenue"] = revenue_by_month
    if can_view_expenses:
        expenses_by_month = [0] * 12
        monthly_expenses = (
            Expense.objects.filter(incurred_at__year=selected_year)
            .values("incurred_at__month")
            .annotate(total=Sum("amount"))
            .order_by("incurred_at__month")
        )
        for row in monthly_expenses:
            expenses_by_month[row["incurred_at__month"] - 1] = float(row["total"])
        chart_data["expenses"] = expenses_by_month
    if can_view_finance and can_view_expenses:
        chart_data["net"] = [
            revenue - expense
            for revenue, expense in zip(
                chart_data["revenue"], chart_data["expenses"]
            )
        ]
    if can_view_clients:
        client_growth = [0] * 12
        monthly_clients = (
            Client.objects.filter(created_at__year=selected_year)
            .values("created_at__month")
            .annotate(total=Count("pk"))
            .order_by("created_at__month")
        )
        for row in monthly_clients:
            client_growth[row["created_at__month"] - 1] = row["total"]
        chart_data["clients"] = client_growth
    if can_view_enquiries:
        enquiry_months = [0] * 12
        request_months = [0] * 12
        monthly_enquiries = (
            Enquiry.objects.filter(
                created_at__year=selected_year,
                request_type=Enquiry.RequestType.GENERAL,
            )
            .values("created_at__month")
            .annotate(total=Count("pk"))
            .order_by("created_at__month")
        )
        monthly_requests = (
            Enquiry.objects.filter(created_at__year=selected_year)
            .exclude(request_type=Enquiry.RequestType.GENERAL)
            .values("created_at__month")
            .annotate(total=Count("pk"))
            .order_by("created_at__month")
        )
        for row in monthly_enquiries:
            enquiry_months[row["created_at__month"] - 1] = row["total"]
        for row in monthly_requests:
            request_months[row["created_at__month"] - 1] = row["total"]
        chart_data["enquiries"] = enquiry_months
        chart_data["requests"] = request_months

    project_status_chart = []
    if can_view_projects:
        status_counts = Project.objects.values("status").annotate(
            total=Count("id")
        ).order_by("status")
        project_status_chart = [
            {
                "status": dict(Project.Status.choices).get(
                    row["status"], row["status"]
                ),
                "total": row["total"],
            }
            for row in status_counts
        ]

    search_query = request.GET.get("q", "").strip()[:100]
    search_results = []
    if search_query:
        if can_view_clients:
            for client in Client.objects.filter(
                Q(name__icontains=search_query)
                | Q(company__icontains=search_query)
                | Q(email__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Client",
                    "title": client.company or client.name,
                    "detail": client.email or client.get_status_display(),
                    "url": (
                        f"{reverse('dashboard:client-list')}?"
                        f"{urlencode({'search': search_query})}"
                    ),
                })
        if can_view_projects:
            for project in Project.objects.select_related("client").filter(
                Q(name__icontains=search_query)
                | Q(project_code__icontains=search_query)
                | Q(client__name__icontains=search_query)
                | Q(client__company__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Project",
                    "title": project.name,
                    "detail": project.client,
                    "url": reverse("dashboard:project-detail", args=(project.pk,)),
                })
        if can_view_enquiries:
            for enquiry in Enquiry.objects.filter(
                Q(reference__icontains=search_query)
                | Q(full_name__icontains=search_query)
                | Q(service__icontains=search_query)
                | Q(subject__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Enquiry",
                    "title": enquiry.reference,
                    "detail": enquiry.full_name,
                    "url": reverse("dashboard:enquiry-detail", args=(enquiry.pk,)),
                })
        if user.has_perm("business.view_invoice"):
            for invoice in Invoice.objects.select_related("client").filter(
                Q(number__icontains=search_query)
                | Q(client__name__icontains=search_query)
                | Q(client__company__icontains=search_query)
                | Q(project__name__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Invoice",
                    "title": invoice.number,
                    "detail": invoice.client,
                    "url": (
                        f"{reverse('admin:business_invoice_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if user.has_perm("business.view_payment"):
            for payment in Payment.objects.select_related(
                "invoice", "invoice__client"
            ).filter(
                Q(invoice__number__icontains=search_query)
                | Q(invoice__client__name__icontains=search_query)
                | Q(reference__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Payment",
                    "title": payment.invoice.number,
                    "detail": payment.invoice.client,
                    "url": (
                        f"{reverse('admin:business_payment_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if user.has_perm("business.view_expense"):
            for expense in Expense.objects.select_related("project").filter(
                Q(description__icontains=search_query)
                | Q(project__name__icontains=search_query)
                | Q(notes__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Expense",
                    "title": expense.description,
                    "detail": expense.project or "Business expense",
                    "url": (
                        f"{reverse('admin:business_expense_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if can_view_tasks:
            for task in EmployeeTask.objects.select_related("project").filter(
                Q(title__icontains=search_query)
                | Q(description__icontains=search_query)
                | Q(project__name__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Task",
                    "title": task.title,
                    "detail": task.project or "Team task",
                    "url": (
                        f"{reverse('admin:business_employeetask_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if user.has_perm("business.view_employee"):
            for employee in Employee.objects.filter(
                Q(name__icontains=search_query)
                | Q(email__icontains=search_query)
                | Q(employee_id__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Team member",
                    "title": employee.name,
                    "detail": employee.department or employee.get_role_display(),
                    "url": (
                        f"{reverse('admin:business_employee_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if can_view_feedback:
            for feedback in ClientFeedback.objects.filter(
                Q(client_name__icontains=search_query)
                | Q(company__icontains=search_query)
                | Q(service__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Feedback",
                    "title": feedback.client_name,
                    "detail": feedback.service,
                    "url": (
                        f"{reverse('admin:business_clientfeedback_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if user.has_perm("business.view_securityreport"):
            for report in SecurityReport.objects.select_related("client").filter(
                Q(title__icontains=search_query)
                | Q(client__name__icontains=search_query)
                | Q(report_type__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Security report",
                    "title": report.title,
                    "detail": report.client,
                    "url": (
                        f"{reverse('admin:business_securityreport_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if user.has_perm("business.view_projectdocument"):
            for document in ProjectDocument.objects.select_related(
                "project"
            ).filter(
                Q(title__icontains=search_query)
                | Q(project__name__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Project document",
                    "title": document.title,
                    "detail": document.project,
                    "url": (
                        f"{reverse('admin:business_projectdocument_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })
        if can_view_activity:
            for activity in AdminActivity.objects.filter(
                Q(user__icontains=search_query)
                | Q(action__icontains=search_query)
                | Q(object_type__icontains=search_query)
                | Q(object_id__icontains=search_query)
            )[:5]:
                search_results.append({
                    "type": "Admin activity",
                    "title": activity.action,
                    "detail": activity.user,
                    "url": (
                        f"{reverse('admin:business_adminactivity_changelist')}?"
                        f"{urlencode({'q': search_query})}"
                    ),
                })

    return {
        "section_title": "Dashboard",
        "dashboard_home": True,
        "notifications_available": True,
        "today": today,
        "counts": counts,
        "nav_counts": nav_counts,
        "chart_data": chart_data,
        "selected_year": selected_year,
        "available_years": range(today.year, max(1999, today.year - 5), -1),
        "search_query": search_query,
        "search_results": search_results,
        "recent_enquiries": (
            Enquiry.objects.select_related("client")[:8]
            if can_view_enquiries
            else []
        ),
        "recent_projects": (
            Project.objects.select_related("client").order_by("-created_at", "-pk")[:8]
            if can_view_projects
            else []
        ),
        "recent_feedback": (
            ClientFeedback.objects.select_related("reviewed_by")[:8]
            if can_view_feedback
            else []
        ),
        "upcoming_projects": (
            Project.objects.select_related("client").filter(
                deadline__gte=today,
                deadline__lte=thirty_days,
            ).exclude(status=Project.Status.COMPLETED).order_by("deadline")[:6]
            if can_view_projects
            else []
        ),
        "recent_payments": (
            Payment.objects.select_related(
                "invoice",
                "invoice__client",
            ).order_by("-received_at", "-pk")[:6]
            if can_view_finance
            else []
        ),
        "pending_tasks": (
            EmployeeTask.objects.select_related(
                "project",
                "assigned_to",
            ).exclude(status=EmployeeTask.Status.DONE).order_by("due_at")[:6]
            if can_view_tasks
            else []
        ),
        "recent_activity": AdminActivity.objects.all()[:8] if can_view_activity else [],
        "project_status_chart": project_status_chart,
    }


def _forbidden_if_missing(request, permission):
    if not request.user.has_perm(permission):
        return render(request, "403.html", status=403)
    return None


def _service_category(service):
    value = service.casefold()
    if any(word in value for word in ("security", "audit", "vapt", "pentest")):
        return Project.ServiceCategory.CYBER_SECURITY
    if any(word in value for word in ("ui", "ux", "design")):
        return Project.ServiceCategory.UI_UX
    if any(word in value for word in ("hosting", "maintenance")):
        return Project.ServiceCategory.HOSTING
    if any(word in value for word in ("marketing", "seo", "social")):
        return Project.ServiceCategory.DIGITAL_MARKETING
    return Project.ServiceCategory.WEBSITE_DEVELOPMENT


@staff_member_required(login_url=settings.LOGIN_URL)
def admin_index(request):
    business_permissions = (
        "business.view_client",
        "business.view_enquiry",
        "business.view_project",
    )
    if request.user.is_superuser or all(
        request.user.has_perm(permission) for permission in business_permissions
    ):
        return render(
            request,
            "admin_dashboard/dashboard.html",
            _dashboard_context(request),
        )
    return render(
        request,
        "admin_dashboard/access_limited.html",
        {"section_title": "Dashboard"},
    )


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_client", raise_exception=True)
def client_list(request, status_filter=None):
    AdminActivity.objects.create(
        user=request.user.get_username(),
        action="client_list_view",
        object_type=Client._meta.label,
        ip_address=request.META.get("REMOTE_ADDR") or None,
    )
    search = request.GET.get("search", "").strip()
    status_filter = status_filter or request.GET.get("status", "").strip()
    clients = Client.objects.annotate(project_count=Count("projects", distinct=True))
    if search:
        clients = clients.filter(
            Q(name__icontains=search)
            | Q(company__icontains=search)
            | Q(email__icontains=search)
            | Q(phone__icontains=search)
        )
    if status_filter in Client.Status.values:
        clients = clients.filter(status=status_filter)
    sort = request.GET.get("sort", "").strip()
    sort_options = {
        "name": "name",
        "company": "company",
        "email": "email",
        "created": "-created_at",
    }
    clients = clients.order_by(sort_options.get(sort, "name"))
    context = {
        "section_title": "Clients",
        "clients": clients,
        "status_choices": Client.Status.choices,
        "search": search,
        "status_filter": status_filter,
        "sort": sort,
    }
    return render(request, "admin_dashboard/client_list.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
def client_form(request, pk=None):
    client = get_object_or_404(Client, pk=pk) if pk else None
    permission = "business.change_client" if client else "business.add_client"
    forbidden = _forbidden_if_missing(request, permission)
    if forbidden:
        return forbidden
    if (
        client
        and (client.source == Client.Source.CALLING_EXECUTIVE or client.calling_requests.exists())
        and (
            request.user.is_superuser
            or (
                request.user.has_perm("business.add_employee")
                and request.user.has_perm("business.change_employee")
            )
        )):
        return redirect("dashboard:calling-client-detail", pk=client.pk)
    if client and request.method == "GET":
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="client_access",
            object_type=Client._meta.label,
            object_id=str(client.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
    if request.method == "POST":
        form = ClientDashboardForm(request.POST, instance=client)
        if form.is_valid():
            previous_status = client.status if client else None
            with transaction.atomic():
                client = form.save(commit=False)
                if (
                    previous_status != Client.Status.ARCHIVED
                    and client.status == Client.Status.ARCHIVED
                ):
                    client.status_before_archive = previous_status or Client.Status.PROSPECT
                elif (
                    previous_status == Client.Status.ARCHIVED
                    and client.status != Client.Status.ARCHIVED
                ):
                    client.status_before_archive = ""
                client.save()
                client.sync_calling_records()
                for employee_id in client.calling_requests.values_list(
                    "executive_id", flat=True
                ).distinct():
                    ExecutiveNotification.objects.create(
                        employee_id=employee_id,
                        title="Client information updated",
                        message=f"Administrator updated shared client record {client.client_id}.",
                        record_url=reverse("crm:clients"),
                    )
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="client_updated" if pk else "client_created",
                    object_type=Client._meta.label,
                    object_id=str(client.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
            messages.success(request, "Client saved successfully.")
            return redirect("dashboard:client-list")
    else:
        form = ClientDashboardForm(instance=client)
    context = {
        "section_title": "Edit Client" if client else "Add Client",
        "form": form,
        "client": client,
        "associated_projects": client.projects.all() if client else [],
    }
    return render(request, "admin_dashboard/client_form.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_enquiry", raise_exception=True)
def enquiry_list(request, new_only=False, folder=None):
    search = request.GET.get("search", "").strip()
    status_filter = request.GET.get("status", "").strip()
    enquiries = Enquiry.objects.select_related("client")
    if new_only or folder == "new":
        enquiries = enquiries.filter(status=Enquiry.Status.NEW)
    elif folder == "accepted":
        enquiries = enquiries.filter(status=Enquiry.Status.ACCEPTED)
    elif folder == "rejected":
        enquiries = enquiries.filter(status=Enquiry.Status.REJECTED)
    elif folder == "pending":
        enquiries = enquiries.filter(
            status__in=(
                Enquiry.Status.ASSIGNED,
                Enquiry.Status.IN_PROGRESS,
                Enquiry.Status.WAITING,
            )
        )
    elif folder == "resolved":
        enquiries = enquiries.filter(
            status__in=(Enquiry.Status.CLOSED, Enquiry.Status.ARCHIVED)
        )
    elif status_filter in Enquiry.Status.values:
        enquiries = enquiries.filter(status=status_filter)
    if search:
        enquiries = enquiries.filter(
            Q(reference__icontains=search)
            | Q(full_name__icontains=search)
            | Q(email__icontains=search)
            | Q(phone__icontains=search)
            | Q(service__icontains=search)
            | Q(subject__icontains=search)
        )
    sort = request.GET.get("sort", "").strip()
    sort_options = {
        "newest": "-created_at",
        "customer": "full_name",
        "status": "status",
        "service": "service",
    }
    enquiries = enquiries.order_by(sort_options.get(sort, "-created_at"))
    labels = {
        "new": "New Enquiries",
        "accepted": "Accepted Requests",
        "rejected": "Rejected Requests",
        "pending": "Pending Enquiries",
        "resolved": "Resolved Enquiries",
    }
    context = {
        "section_title": labels.get(folder, "New Requests" if new_only else "Enquiries"),
        "enquiries": enquiries,
        "status_choices": Enquiry.Status.choices,
        "search": search,
        "status_filter": status_filter,
        "new_only": new_only,
        "folder": folder,
        "sort": sort,
    }
    return render(request, "admin_dashboard/enquiry_list.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_enquiry", raise_exception=True)
def enquiry_detail(request, pk):
    enquiry = get_object_or_404(Enquiry, pk=pk)
    forbidden = _forbidden_if_missing(request, "business.change_enquiry")
    if request.method == "POST" and forbidden:
        return forbidden
    if request.method == "POST":
        form = EnquiryDashboardForm(request.POST, instance=enquiry)
        if form.is_valid():
            response_text = form.cleaned_data["admin_response"].strip()
            with transaction.atomic():
                enquiry = form.save(commit=False)
                if response_text:
                    enquiry.responded_at = timezone.now()
                enquiry.save()
            if response_text:
                try:
                    send_mail(
                        f"Cyber Shield response: {enquiry.reference}",
                        response_text,
                        settings.DEFAULT_FROM_EMAIL,
                        [enquiry.email],
                        fail_silently=False,
                    )
                    messages.success(request, "Enquiry updated and response sent.")
                except (EmailDeliveryError, SMTPException, OSError):
                    messages.error(
                        request,
                        "Enquiry saved, but the response email could not be sent.",
                    )
            else:
                messages.success(request, "Enquiry updated.")
            return redirect("dashboard:enquiry-detail", pk=enquiry.pk)
    else:
        form = EnquiryDashboardForm(instance=enquiry)
    context = {
        "section_title": f"Enquiry {enquiry.reference}",
        "enquiry": enquiry,
        "form": form,
        "can_change": request.user.has_perm("business.change_enquiry"),
        "can_add_project": request.user.has_perm("business.add_project"),
        "existing_project": getattr(enquiry, "project", None),
    }
    return render(request, "admin_dashboard/enquiry_detail.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_clientfeedback", raise_exception=True)
def feedback_list(request, status_filter=None):
    search = request.GET.get("search", "").strip()
    status_filter = status_filter or request.GET.get("status", "").strip()
    feedback = ClientFeedback.objects.select_related("reviewed_by")
    if status_filter in ClientFeedback.Status.values:
        feedback = feedback.filter(status=status_filter)
    if search:
        feedback = feedback.filter(
            Q(client_name__icontains=search)
            | Q(email__icontains=search)
            | Q(company__icontains=search)
            | Q(service__icontains=search)
            | Q(project_reference__icontains=search)
            | Q(feedback__icontains=search)
        )
    feedback = feedback.order_by("-created_at")
    context = {
        "section_title": "Client Feedback",
        "feedback": feedback,
        "status_choices": ClientFeedback.Status.choices,
        "status_filter": status_filter,
        "search": search,
    }
    return render(request, "admin_dashboard/feedback_list.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_clientfeedback", raise_exception=True)
def feedback_detail(request, pk):
    feedback = get_object_or_404(ClientFeedback.objects.select_related("reviewed_by"), pk=pk)
    can_change = request.user.has_perm("business.change_clientfeedback")
    forbidden = _forbidden_if_missing(request, "business.change_clientfeedback")
    if request.method == "POST" and forbidden:
        return forbidden
    if request.method == "POST":
        previous_status = feedback.status
        previous_verified = feedback.verified
        form = ClientFeedbackDashboardForm(request.POST, instance=feedback)
        if form.is_valid():
            feedback = form.save(commit=False)
            if (
                feedback.status != previous_status
                or feedback.verified != previous_verified
            ):
                feedback.reviewed_by = request.user
                feedback.reviewed_at = timezone.now()
            feedback.save()
            messages.success(request, "Client feedback review saved.")
            return redirect("dashboard:feedback-detail", pk=feedback.pk)
    else:
        form = ClientFeedbackDashboardForm(instance=feedback)
    context = {
        "section_title": f"Feedback · {feedback.client_name}",
        "feedback": feedback,
        "form": form,
        "can_change": can_change,
    }
    return render(request, "admin_dashboard/feedback_detail.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@require_POST
def convert_enquiry_to_project(request, pk):
    forbidden = _forbidden_if_missing(request, "business.add_project")
    if forbidden:
        return forbidden
    forbidden = _forbidden_if_missing(request, "business.change_enquiry")
    if forbidden:
        return forbidden
    with transaction.atomic():
        enquiry = get_object_or_404(Enquiry.objects.select_for_update(), pk=pk)
        if enquiry.status != Enquiry.Status.ACCEPTED:
            messages.error(request, "Only accepted enquiries can be converted.")
            return redirect("dashboard:enquiry-detail", pk=enquiry.pk)
        project = Project.objects.filter(source_enquiry=enquiry).first()
        if project:
            return redirect("dashboard:project-detail", pk=project.pk)
        client = Client.objects.filter(email__iexact=enquiry.email).first()
        if client is None:
            client = Client.objects.create(
                name=enquiry.full_name,
                company=enquiry.company,
                email=enquiry.email,
                phone=enquiry.phone,
                status=Client.Status.PROSPECT,
                source=Client.Source.ENQUIRY,
                requirements=enquiry.message,
                history=f"Created from enquiry {enquiry.reference}.",
            )
        project = Project.objects.create(
            source_enquiry=enquiry,
            client=client,
            name=enquiry.subject or enquiry.service,
            requirements=enquiry.message,
            service_category=_service_category(enquiry.service),
            status=Project.Status.PENDING,
        )
        enquiry.client = client
        enquiry.save(update_fields=["client", "updated_at"])
    messages.success(request, "Accepted enquiry converted to a project.")
    return redirect("dashboard:project-detail", pk=project.pk)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_project", raise_exception=True)
def project_list(request, status_filter=None):
    search = request.GET.get("search", "").strip()
    status_filter = status_filter or request.GET.get("status", "").strip()
    projects = Project.objects.select_related("client")
    if status_filter in Project.Status.values:
        projects = projects.filter(status=status_filter)
    if search:
        projects = projects.filter(
            Q(name__icontains=search)
            | Q(client__name__icontains=search)
            | Q(client__company__icontains=search)
            | Q(requirements__icontains=search)
        )
    status_label = (
        dict(Project.Status.choices).get(status_filter, "All Projects")
        if status_filter
        else "All Projects"
    )
    sort = request.GET.get("sort", "").strip()
    sort_options = {
        "name": "name",
        "deadline": "deadline",
        "progress": "-progress",
        "status": "status",
    }
    projects = projects.order_by(sort_options.get(sort, "deadline"))
    context = {
        "section_title": status_label,
        "projects": projects,
        "status_choices": Project.Status.choices,
        "search": search,
        "status_filter": status_filter,
        "sort": sort,
    }
    return render(request, "admin_dashboard/project_list.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
def project_create(request):
    forbidden = _forbidden_if_missing(request, "business.add_project")
    if forbidden:
        return forbidden
    if request.method == "POST":
        form = ProjectDashboardForm(request.POST)
        if form.is_valid():
            project = form.save()
            messages.success(request, "Project created successfully.")
            return redirect("dashboard:project-detail", pk=project.pk)
    else:
        form = ProjectDashboardForm()
    context = {"section_title": "Add Project", "form": form}
    return render(request, "admin_dashboard/project_form.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
@permission_required("business.view_project", raise_exception=True)
def project_detail(request, pk):
    project = get_object_or_404(
        Project.objects.select_related("client").prefetch_related("documents"),
        pk=pk,
    )
    can_change = request.user.has_perm("business.change_project")
    can_add_document = request.user.has_perm("business.add_projectdocument")
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "upload":
            forbidden = _forbidden_if_missing(request, "business.add_projectdocument")
            if forbidden:
                return forbidden
            document_form = ProjectDocumentDashboardForm(
                request.POST,
                request.FILES,
            )
            if document_form.is_valid():
                document = document_form.save(commit=False)
                document.project = project
                document.uploaded_by = request.user
                document.save()
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="project_document_uploaded",
                    object_type=ProjectDocument._meta.label,
                    object_id=str(document.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                messages.success(request, "Project document uploaded.")
                return redirect("dashboard:project-detail", pk=project.pk)
        else:
            forbidden = _forbidden_if_missing(request, "business.change_project")
            if forbidden:
                return forbidden
            form = ProjectDashboardForm(request.POST, instance=project)
            if form.is_valid():
                form.save()
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="project_updated",
                    object_type=Project._meta.label,
                    object_id=str(project.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                messages.success(request, "Project updated.")
                return redirect("dashboard:project-detail", pk=project.pk)
    else:
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="project_access",
            object_type=Project._meta.label,
            object_id=str(project.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        form = ProjectDashboardForm(instance=project)
        document_form = ProjectDocumentDashboardForm()
    if request.method == "POST" and action != "upload":
        document_form = ProjectDocumentDashboardForm()
    elif request.method == "POST":
        form = ProjectDashboardForm(instance=project)
    context = {
        "section_title": project.name,
        "project": project,
        "form": form,
        "document_form": document_form,
        "can_change": can_change,
        "can_add_document": can_add_document,
    }
    return render(request, "admin_dashboard/project_detail.html", context)


@_dashboard_permissions
def settings_view(request):
    recovery_email = getattr(request.user, "admin_recovery_email", None)
    recovery_email_verified = bool(
        recovery_email and recovery_email.is_verified_for(request.user)
    )
    context = {
        "section_title": "Settings",
        "session_timeout_minutes": SecurityPolicy.current().session_timeout_minutes,
        "recovery_email": (
            recovery_email.email if recovery_email_verified else ""
        ),
        "recovery_email_verified": recovery_email_verified,
    }
    return render(request, "admin_dashboard/settings.html", context)


@staff_member_required(login_url=settings.LOGIN_URL)
def security_policy_view(request):
    if not request.user.is_superuser:
        from django.http import HttpResponseForbidden

        return HttpResponseForbidden("Super Admin access is required.")
    policy = SecurityPolicy.current()
    if request.method == "POST":
        form = SecurityPolicyForm(request.POST, instance=policy)
        if form.is_valid():
            policy = form.save(commit=False)
            policy.updated_by = request.user
            policy.save()
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="security_policy_changed",
                object_type="admin_security.securitypolicy",
                object_id="1",
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            messages.success(request, "Security policy updated and audited.")
            return redirect("dashboard:security-policy")
    else:
        form = SecurityPolicyForm(instance=policy)
    return render(
        request,
        "admin_dashboard/security_policy.html",
        {
            "section_title": "Security Policy",
            "form": form,
            "policy": policy,
        },
    )
