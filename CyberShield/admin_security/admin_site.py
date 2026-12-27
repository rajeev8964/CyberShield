import hashlib
import hmac
import logging
import os
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.admin import AdminSite
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models import Avg, Count, DecimalField, F, Sum, Value
from django.db.models.functions import Coalesce
from django.http import HttpResponseForbidden, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, render
from django.urls import path, reverse
from django.utils.dateparse import parse_date
from django.utils import timezone

from business.forms import ProjectCreateForm

from .forms import AdminLoginForm
from .models import AdminAccountProfile, AdminLoginThrottle
from .views import email_delivery_state


MAX_FAILURES = 5
WINDOW = timedelta(minutes=15)
LOCKOUT = timedelta(minutes=15)
logger = logging.getLogger(__name__)


def _throttle_key(request):
    username = request.POST.get("username", "").strip().casefold()
    address = request.META.get("REMOTE_ADDR", "")
    value = f"{address}\0{username}".encode("utf-8")
    return hmac.new(settings.SECRET_KEY.encode("utf-8"), value, hashlib.sha256).hexdigest()


class CyberShieldAdminSite(AdminSite):
    site_header = "Cyber Shield administration"
    site_title = "Cyber Shield admin"
    index_title = "Admin Dashboard"
    index_template = "admin/business_index.html"
    login_form = AdminLoginForm

    def get_urls(self):
        custom_urls = [
            path(
                "dashboard/enquiry/<int:pk>/<str:action>/",
                self.admin_view(self._enquiry_action),
                name="dashboard_enquiry_action",
            ),
        ]
        return custom_urls + super().get_urls()

    def _enquiry_action(self, request, pk, action):
        from business.models import AdminActivity, Client, Enquiry

        allowed_actions = {"accept", "reject", "convert", "create_project"}
        if action not in allowed_actions:
            return JsonResponse({"error": "Unknown client request action."}, status=400)

        model_admin = self._registry.get(Enquiry)
        if model_admin is None or not model_admin.has_change_permission(request):
            return HttpResponseForbidden("You do not have permission to manage this request.")

        enquiry = get_object_or_404(Enquiry, pk=pk)
        if action == "create_project":
            if request.method != "GET":
                return JsonResponse({"error": "Use a GET request."}, status=405)
            url = f"{reverse(f'{self.name}:index')}?{urlencode({'create_project': pk})}"
            return HttpResponseRedirect(url)

        if request.method != "POST":
            return JsonResponse({"error": "Use a POST request."}, status=405)

        try:
            with transaction.atomic():
                if action == "accept":
                    enquiry.status = Enquiry.Status.ACCEPTED
                    enquiry.save(update_fields=["status", "updated_at"])
                elif action == "reject":
                    enquiry.status = Enquiry.Status.REJECTED
                    enquiry.save(update_fields=["status", "updated_at"])
                elif action == "convert":
                    client = Client.objects.filter(email__iexact=enquiry.email).first()
                    if client is None:
                        client = Client.objects.create(
                            name=enquiry.full_name,
                            company=enquiry.company,
                            email=enquiry.email,
                            phone=enquiry.phone,
                            status=Client.Status.PROSPECT,
                        )
                    enquiry.client = client
                    enquiry.status = Enquiry.Status.ACCEPTED
                    enquiry.save(update_fields=["client", "status", "updated_at"])

                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action=action,
                    object_type=Enquiry._meta.label,
                    object_id=str(enquiry.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
        except (DatabaseError, IntegrityError):
            logger.exception("Could not update client request %s", pk)
            return JsonResponse(
                {"error": "Unable to update the client request. Please retry."},
                status=500,
            )

        return JsonResponse(
            {
                "saved": True,
                "action": action,
                "status": enquiry.get_status_display(),
            }
        )

    def _record_activity(self, request, action):
        from business.models import AdminActivity

        user = getattr(request, "user", None)
        AdminActivity.objects.create(
            user=user.get_username() if user and user.is_authenticated else "unknown",
            action=action,
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )

    def login(self, request, extra_context=None):
        if request.method != "POST":
            return super().login(request, extra_context)

        key = _throttle_key(request)
        now = timezone.now()
        attempt = AdminLoginThrottle.objects.filter(key=key).first()
        if attempt and attempt.locked_until and attempt.locked_until > now:
            seconds = max(1, int((attempt.locked_until - now).total_seconds()))
            request.current_app = self.name
            response = render(
                request,
                self.login_template or "admin/login.html",
                {
                    **self.each_context(request),
                    "title": "Secure Admin Portal",
                    "form": self.login_form(request=request),
                    "app_path": request.get_full_path(),
                    "next": request.POST.get("next", request.GET.get("next", "")),
                    "login_throttled": True,
                    "retry_after": seconds,
                },
                status=429,
            )
            response["Retry-After"] = str(seconds)
            return response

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
            remember_me = request.POST.get("remember_me") in ("on", "true", "1")
            request.session.set_expiry(
                settings.SESSION_COOKIE_AGE if remember_me else 0
            )
            AdminLoginThrottle.objects.filter(key=key).delete()
            self._record_activity(request, "login")
        return response

    def logout(self, request, extra_context=None):
        if request.user.is_authenticated:
            self._record_activity(request, "logout")
        return super().logout(request, extra_context)

    def _navigation_groups(self, request):
        from django.contrib.auth import get_user_model
        from django.contrib.auth.models import Group
        from business import models as business_models

        user_model = get_user_model()

        def model_link(model, label, query=None):
            model_admin = self._registry.get(model)
            if model_admin is None:
                return None
            if model_admin.has_view_permission(request):
                action = "changelist"
            elif model_admin.has_add_permission(request):
                action = "add"
            else:
                return None
            url = reverse(
                f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_{action}"
            )
            path = url
            if query:
                url = f"{url}?{urlencode(query)}"
            active = (
                request.path == path
                if path == reverse(f"{self.name}:index")
                else request.path.startswith(path)
            )
            return {"label": label, "url": url, "active": active}

        def group(label, entries):
            links = [link for model, title in entries if (link := model_link(model, title))]
            return {"label": label, "links": links} if links else None

        def dashboard_anchor(label, anchor):
            return {
                "label": label,
                "url": f"{reverse(f'{self.name}:index')}#{anchor}",
                "active": False,
            }

        overview_links = [
            {
                "label": "Dashboard",
                "url": reverse(f"{self.name}:index"),
                "active": request.path == reverse(f"{self.name}:index"),
            },
            dashboard_anchor("Analytics", "cs-charts"),
        ]
        notification_link = model_link(
            business_models.AdminNotification,
            "Notifications",
        )
        if notification_link:
            notification_link["count"] = business_models.AdminNotification.objects.filter(
                read_at__isnull=True
            ).count()
            overview_links.append(notification_link)

        groups = [
            {"label": "Overview", "links": overview_links},
            group(
                "Business management",
                [
                    (business_models.Enquiry, "Client requests"),
                    (business_models.Client, "Clients"),
                    (business_models.Project, "Projects"),
                    (business_models.EmployeeTask, "Tasks"),
                    (business_models.ServiceEntry, "Services"),
                    (business_models.MeetingRequest, "Meetings"),
                ],
            ),
            group(
                "Team management",
                [
                    (business_models.Employee, "Staff members"),
                    (business_models.Attendance, "Attendance"),
                    (business_models.Project, "Project assignments"),
                    (business_models.InternshipApplication, "Internship applications"),
                ],
            ),
            group(
                "Finance",
                [
                    (business_models.Payment, "Revenue"),
                    (business_models.Invoice, "Invoices"),
                    (business_models.Payment, "Payments"),
                    (business_models.Expense, "Expenses"),
                ],
            ),
            group(
                "Cyber security",
                [
                    (
                        business_models.Enquiry,
                        "Security audit requests",
                    ),
                    (business_models.SecurityReport, "Security reports"),
                    (business_models.SecurityReport, "Remediation tracking"),
                ],
            ),
            group(
                "Customer support",
                [
                    (business_models.SupportTicket, "Support tickets"),
                    (business_models.Enquiry, "Contact enquiries"),
                    (business_models.CallbackRequest, "Callback requests"),
                ],
            ),
            group(
                "Website management",
                [
                    (business_models.CompanyProfile, "Website content"),
                    (business_models.PricingEntry, "Pricing and packages"),
                    (business_models.BlogPost, "Blog management"),
                    (business_models.PortfolioEntry, "Portfolio management"),
                    (business_models.SEOEntry, "SEO management"),
                ],
            ),
        ]

        audit_request_link = model_link(
            business_models.Enquiry,
            "Security audit requests",
            {"request_type__exact": business_models.Enquiry.RequestType.SECURITY_AUDIT},
        )
        remediation_link = model_link(
            business_models.SecurityReport,
            "Remediation tracking",
            {
                "remediation_status__exact": (
                    business_models.SecurityReport.RemediationStatus.IN_PROGRESS
                )
            },
        )
        cyber_group = next(
            (item for item in groups if item and item["label"] == "Cyber security"),
            None,
        )
        if cyber_group and audit_request_link:
            cyber_group["links"][0] = audit_request_link
        if cyber_group and remediation_link:
            cyber_group["links"][2] = remediation_link

        system_links = []
        activity_link = model_link(business_models.AdminActivity, "Activity logs")
        if activity_link:
            system_links.append(activity_link)

        for model, label in ((user_model, "User roles"), (Group, "User permissions")):
            link = model_link(model, label)
            if link:
                system_links.append(link)
        if request.user.has_usable_password():
            system_links.append(
                {
                    "label": "Settings",
                    "url": reverse(f"{self.name}:password_change"),
                    "active": request.path.startswith(
                        reverse(f"{self.name}:password_change")
                    ),
                }
            )
        if system_links:
            groups.append({"label": "System", "links": system_links})

        account_links = []
        user_model_admin = self._registry.get(user_model)
        if user_model_admin and user_model_admin.has_change_permission(request, request.user):
            account_links.append(
                {
                    "label": "My profile",
                    "url": reverse(
                        f"{self.name}:{user_model._meta.app_label}_{user_model._meta.model_name}_change",
                        args=(request.user.pk,),
                    ),
                    "active": request.path.startswith(
                        reverse(
                            f"{self.name}:{user_model._meta.app_label}_{user_model._meta.model_name}_change",
                            args=(request.user.pk,),
                        )
                    ),
                }
            )
        if account_links:
            groups.append({"label": "Account", "links": account_links})
        return [item for item in groups if item and item["links"]]

    def each_context(self, request):
        context = super().each_context(request)
        context["cs_navigation_groups"] = []
        context["cs_unread_notification_count"] = 0
        context["cs_notification_url"] = ""
        context["cs_profile_url"] = ""
        context["cs_admin_role"] = "Administrator"
        context["cs_notifications"] = []
        context["cs_can_create_project"] = False
        if request.user.is_authenticated:
            from business.models import AdminNotification

            context["cs_navigation_groups"] = self._navigation_groups(request)
            notification_admin = self._registry.get(AdminNotification)
            if notification_admin and notification_admin.has_view_permission(request):
                context["cs_unread_notification_count"] = AdminNotification.objects.filter(
                    read_at__isnull=True
                ).count()
                context["cs_notifications"] = list(
                    AdminNotification.objects.filter(read_at__isnull=True)
                    .select_related("enquiry")[:5]
                )
                context["cs_notification_url"] = reverse(
                    f"{self.name}:business_adminnotification_changelist"
                )
            profile = AdminAccountProfile.objects.filter(user=request.user).first()
            if profile:
                context["cs_admin_role"] = profile.role

            from business.models import Project

            project_admin = self._registry.get(Project)
            if project_admin:
                context["cs_can_create_project"] = project_admin.has_add_permission(request)

            from django.contrib.auth import get_user_model

            user_model_admin = self._registry.get(get_user_model())
            if (
                user_model_admin
                and user_model_admin.has_change_permission(request, request.user)
            ):
                context["cs_profile_url"] = reverse(
                    f"{self.name}:{request.user._meta.app_label}_{request.user._meta.model_name}_change",
                    args=(request.user.pk,),
                )
        context["cs_admin_now"] = timezone.localtime()
        return context

    def index(self, request, extra_context=None):
        from business.models import (
            AdminActivity,
            AdminNotification,
            CallbackRequest,
            CaseStudy,
            Client,
            Employee,
            EmployeeTask,
            Enquiry,
            Expense,
            FAQEntry,
            InternshipApplication,
            Invoice,
            LegalPage,
            MeetingRequest,
            Payment,
            PortfolioEntry,
            Project,
            ProjectDocument,
            PricingEntry,
            SecurityReport,
            SEOEntry,
            ServiceEntry,
            SupportTicket,
            TicketReply,
            BlogPost,
            CompanyProfile,
        )
        from django.contrib.auth import get_user_model
        from django.contrib.auth.models import Group

        now = timezone.localtime()
        default_end_date = now.date()
        default_start_index = now.year * 12 + now.month - 1 - 5
        default_start_date = date(
            default_start_index // 12,
            default_start_index % 12 + 1,
            1,
        )
        raw_start_date = request.GET.get("date_from", "").strip()
        raw_end_date = request.GET.get("date_to", "").strip()
        parsed_start_date = parse_date(raw_start_date) if raw_start_date else default_start_date
        parsed_end_date = parse_date(raw_end_date) if raw_end_date else default_end_date
        dashboard_date_error = ""
        if (
            parsed_start_date is None
            or parsed_end_date is None
            or parsed_start_date > parsed_end_date
            or (parsed_end_date - parsed_start_date).days > 730
        ):
            parsed_start_date = default_start_date
            parsed_end_date = default_end_date
            dashboard_date_error = "Enter a valid range of up to two years; showing the last six months."

        def can_view(model):
            model_admin = self._registry.get(model)
            return bool(model_admin and model_admin.has_view_permission(request))

        model_groups = [
            (
                "Clients & sales",
                [
                    (Enquiry, "Enquiries"),
                    (Client, "Clients"),
                    (MeetingRequest, "Meetings"),
                    (CallbackRequest, "Callback requests"),
                    (SupportTicket, "Support tickets"),
                    (TicketReply, "Ticket replies"),
                    (InternshipApplication, "Careers"),
                ],
            ),
            (
                "Projects & people",
                [
                    (Project, "Projects"),
                    (ProjectDocument, "Project documents"),
                    (EmployeeTask, "Employee tasks"),
                    (Employee, "Employees"),
                ],
            ),
            (
                "Finance",
                [(Invoice, "Invoices"), (Payment, "Payments"), (Expense, "Expenses")],
            ),
            ("Security", [(SecurityReport, "Security reports")]),
            (
                "Website & content",
                [
                    (ServiceEntry, "Services"),
                    (PricingEntry, "Pricing"),
                    (BlogPost, "Blog posts"),
                    (PortfolioEntry, "Portfolio"),
                    (CaseStudy, "Case studies"),
                    (FAQEntry, "FAQs"),
                    (LegalPage, "Legal pages"),
                    (SEOEntry, "SEO records"),
                    (CompanyProfile, "Company profile"),
                ],
            ),
            (
                "Audit & notifications",
                [(AdminNotification, "Notifications"), (AdminActivity, "Admin activity")],
            ),
        ]
        dashboard_groups = []
        dashboard_models = []
        for group_label, models in model_groups:
            links = []
            for model, label in models:
                model_admin = self._registry.get(model)
                if model_admin is None:
                    continue
                dashboard_models.append(model)
                if model_admin.has_view_permission(request):
                    view_name = f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_changelist"
                elif model_admin.has_add_permission(request):
                    view_name = f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_add"
                else:
                    continue
                links.append({"label": label, "url": reverse(view_name)})
            if links:
                dashboard_groups.append({"label": group_label, "links": links})

        dashboard_stats = []

        def add_stat(label, value, model, detail=""):
            if not can_view(model):
                return
            stat = {"label": label, "value": value, "detail": detail}
            target_admin = self._registry.get(model)
            if target_admin and target_admin.has_view_permission(request):
                stat["url"] = reverse(
                    f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_changelist"
                )
            dashboard_stats.append(stat)

        if can_view(Client):
            add_stat("Total clients", Client.objects.count(), Client, "Client records")
        if can_view(Enquiry):
            enquiry_count = Enquiry.objects.count()
            add_stat(
                "Total enquiries",
                enquiry_count,
                Enquiry,
                "All received enquiries",
            )
            add_stat(
                "New enquiries",
                Enquiry.objects.filter(status=Enquiry.Status.NEW).count(),
                Enquiry,
            )
        if can_view(Project):
            active_projects = Project.objects.filter(
                status__in=[
                    Project.Status.ACTIVE,
                    Project.Status.IN_PROGRESS,
                ]
            ).count()
            project_progress = Project.objects.aggregate(progress=Avg("progress"))["progress"] or 0
            add_stat(
                "Active projects",
                active_projects,
                Project,
                f"{round(project_progress)}% average completion",
            )
            add_stat(
                "Completed projects",
                Project.objects.filter(status=Project.Status.COMPLETED).count(),
                Project,
            )
            add_stat(
                "Pending projects",
                Project.objects.filter(
                    status__in=[Project.Status.PLANNED, Project.Status.PENDING, Project.Status.ON_HOLD]
                ).count(),
                Project,
            )
        monthly_revenue = Decimal("0.00")
        monthly_expenses = Decimal("0.00")
        if can_view(Payment):
            revenue = Payment.objects.aggregate(
                amount=Coalesce(Sum("amount"), Value(Decimal("0.00")))
            )["amount"]
            monthly_revenue = Payment.objects.filter(
                received_at__year=now.year,
                received_at__month=now.month,
            ).aggregate(amount=Coalesce(Sum("amount"), Value(Decimal("0.00"))))["amount"]
            add_stat(
                "Total revenue",
                f"₹{revenue:,.2f}",
                Payment,
                "All recorded payments",
            )
            add_stat(
                "Monthly revenue",
                f"₹{monthly_revenue:,.2f}",
                Payment,
                now.strftime("%B %Y"),
            )
        if can_view(Invoice) and can_view(Payment):
            pending_amount = (
                Invoice.objects.exclude(status__in=[Invoice.Status.PAID, Invoice.Status.VOID])
                .annotate(
                    paid_total=Coalesce(
                        Sum("payments__amount"),
                        Value(Decimal("0.00")),
                        output_field=DecimalField(max_digits=12, decimal_places=2),
                    )
                )
                .aggregate(
                    amount=Coalesce(
                        Sum(F("total_amount") - F("paid_total")),
                        Value(Decimal("0.00")),
                        output_field=DecimalField(max_digits=14, decimal_places=2),
                    )
                )["amount"]
            )
            add_stat(
                "Pending payments",
                f"₹{pending_amount:,.2f}",
                Invoice,
                "Balance due",
            )
        if can_view(Employee):
            add_stat("Total employees", Employee.objects.count(), Employee, "Staff records")
        if can_view(InternshipApplication):
            add_stat(
                "Internship applications",
                InternshipApplication.objects.count(),
                InternshipApplication,
                "All applications",
            )
        if can_view(SupportTicket):
            add_stat(
                "Open support tickets",
                SupportTicket.objects.exclude(
                    status__in=[SupportTicket.Status.RESOLVED, SupportTicket.Status.CLOSED]
                ).count(),
                SupportTicket,
            )
        if can_view(Enquiry):
            add_stat(
                "Pending security audits",
                Enquiry.objects.filter(
                    request_type=Enquiry.RequestType.SECURITY_AUDIT,
                    status__in=[
                        Enquiry.Status.NEW,
                        Enquiry.Status.ASSIGNED,
                        Enquiry.Status.IN_PROGRESS,
                        Enquiry.Status.WAITING,
                    ],
                ).count(),
                Enquiry,
                "Awaiting completion",
            )
        if can_view(MeetingRequest):
            add_stat(
                "Upcoming meetings",
                MeetingRequest.objects.filter(
                    preferred_at__gte=now,
                    status__in=[MeetingRequest.Status.PENDING, MeetingRequest.Status.CONFIRMED],
                ).count(),
                MeetingRequest,
            )
        if can_view(CallbackRequest):
            add_stat(
                "Pending callbacks",
                CallbackRequest.objects.filter(status=CallbackRequest.Status.PENDING).count(),
                CallbackRequest,
            )
        if can_view(SecurityReport):
            add_stat("Security reports", SecurityReport.objects.count(), SecurityReport)
        if can_view(Expense):
            expense_total = Expense.objects.aggregate(
                amount=Coalesce(Sum("amount"), Value(Decimal("0.00")))
            )["amount"]
            monthly_expenses = Expense.objects.filter(
                incurred_at__year=now.year,
                incurred_at__month=now.month,
            ).aggregate(amount=Coalesce(Sum("amount"), Value(Decimal("0.00"))))["amount"]
            add_stat(
                "Total expenses",
                f"₹{expense_total:,.2f}",
                Expense,
                "All recorded expenses",
            )
            add_stat(
                "Monthly expenses",
                f"₹{monthly_expenses:,.2f}",
                Expense,
                now.strftime("%B %Y"),
            )
        if can_view(Payment) and can_view(Expense):
            add_stat(
                "Net profit",
                f"₹{monthly_revenue - monthly_expenses:,.2f}",
                Payment,
                "Revenue less recorded expenses",
            )

        overview_label_map = {
            "Total clients": "Total clients",
            "New enquiries": "New client requests",
            "Active projects": "Active projects",
            "Completed projects": "Completed projects",
            "Total employees": "Total staff",
            "Monthly revenue": "Monthly revenue",
            "Pending payments": "Pending payments",
            "Open support tickets": "Open support tickets",
            "Pending security audits": "Security audit requests",
        }
        dashboard_overview_stats = []
        for source_label in overview_label_map:
            stat = next(
                (item for item in dashboard_stats if item["label"] == source_label),
                None,
            )
            if stat:
                dashboard_overview_stats.append(
                    {
                        **stat,
                        "label": overview_label_map[source_label],
                    }
                )

        quick_actions = []
        for model, label in (
            (Client, "Add client"),
            (Project, "Create project"),
            (Employee, "Add employee"),
            (Invoice, "Create invoice"),
            (EmployeeTask, "Assign task"),
            (SecurityReport, "Upload security report"),
            (MeetingRequest, "Schedule meeting"),
        ):
            model_admin = self._registry.get(model)
            if model_admin and model_admin.has_add_permission(request):
                quick_actions.append(
                    {
                        "label": label,
                        "url": reverse(
                            f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_add"
                        ),
                    }
                )
        support_admin = self._registry.get(SupportTicket)
        if support_admin:
            if support_admin.has_view_permission(request):
                quick_actions.append(
                    {
                        "label": "Manage support tickets",
                        "url": reverse(
                            f"{self.name}:business_supportticket_changelist"
                        ),
                    }
                )
            elif support_admin.has_add_permission(request):
                quick_actions.append(
                    {
                        "label": "Create support ticket",
                        "url": reverse(f"{self.name}:business_supportticket_add"),
                    }
                )

        active_projects = []
        project_kanban = {
            "pending": [],
            "in_progress": [],
            "under_review": [],
            "completed": [],
        }
        project_admin = self._registry.get(Project)
        if project_admin and project_admin.has_view_permission(request):
            project_url_action = (
                "change"
                if project_admin.has_change_permission(request)
                else "changelist"
            )
            project_url_name = (
                f"{self.name}:business_project_{project_url_action}"
            )

            def project_item(project):
                return {
                    "record": project,
                    "url": reverse(
                        project_url_name,
                        args=(project.pk,) if project_url_action == "change" else None,
                    ),
                }

            active_projects = [
                project_item(project)
                for project in Project.objects.filter(
                    status__in=[
                        Project.Status.ACTIVE,
                        Project.Status.IN_PROGRESS,
                    ]
                )
                .prefetch_related("employees")
                .order_by("deadline", "name")[:6]
            ]
            project_kanban = {
                "pending": [
                    project_item(project)
                    for project in Project.objects.filter(
                        status__in=[
                            Project.Status.PLANNED,
                            Project.Status.PENDING,
                        ]
                    ).select_related("client").order_by("deadline", "name")[:8]
                ],
                "in_progress": [
                    project_item(project)
                    for project in Project.objects.filter(
                        status__in=[
                            Project.Status.ACTIVE,
                            Project.Status.IN_PROGRESS,
                        ]
                    ).select_related("client").order_by("deadline", "name")[:8]
                ],
                "under_review": [
                    project_item(project)
                    for project in Project.objects.filter(
                        status=Project.Status.UNDER_REVIEW
                    ).select_related("client").order_by("deadline", "name")[:8]
                ],
                "completed": [
                    project_item(project)
                    for project in Project.objects.filter(
                        status=Project.Status.COMPLETED
                    ).select_related("client").order_by("-updated_at", "name")[:8]
                ],
            }

        recent_security_reports = []
        security_admin = self._registry.get(SecurityReport)
        if security_admin and security_admin.has_view_permission(request):
            report_url_action = (
                "change"
                if security_admin.has_change_permission(request)
                else "changelist"
            )
            report_url_name = (
                f"{self.name}:business_securityreport_{report_url_action}"
            )
            recent_security_reports = [
                {
                    "record": report,
                    "url": reverse(
                        report_url_name,
                        args=(report.pk,) if report_url_action == "change" else None,
                    ),
                }
                for report in SecurityReport.objects.select_related("client")[:5]
            ]

        project_create_form = ProjectCreateForm(
            client_queryset=(
                Client.objects.all() if can_view(Client) else Client.objects.none()
            ),
            employee_queryset=(
                Employee.objects.filter(status=Employee.Status.ACTIVE)
                if can_view(Employee)
                else Employee.objects.none()
            ),
        )
        project_create_enquiry = None
        project_modal_open = request.GET.get("open_project") == "1"
        create_project_id = request.GET.get("create_project", "").strip()
        if create_project_id.isdigit() and can_view(Enquiry):
            project_create_enquiry = Enquiry.objects.filter(pk=int(create_project_id)).first()
            if project_create_enquiry:
                project_modal_open = True
                service_category = Project.ServiceCategory.WEBSITE_DEVELOPMENT
                service_category_name = (
                    ServiceEntry.objects.filter(
                        name__iexact=project_create_enquiry.service
                    )
                    .values_list("category", flat=True)
                    .first()
                )
                if service_category_name:
                    category = service_category_name.casefold()
                    if "cyber" in category:
                        service_category = Project.ServiceCategory.CYBER_SECURITY
                    elif "website development" in category:
                        service_category = Project.ServiceCategory.WEBSITE_DEVELOPMENT
                    elif "design" in category:
                        service_category = Project.ServiceCategory.UI_UX
                    elif "hosting" in category:
                        service_category = Project.ServiceCategory.HOSTING
                    elif "marketing" in category:
                        service_category = Project.ServiceCategory.DIGITAL_MARKETING

                project_create_form.initial.update(
                    {
                        "name": project_create_enquiry.subject,
                        "client": project_create_enquiry.client_id,
                        "service_category": service_category,
                        "requirements": project_create_enquiry.message,
                        "start_date": timezone.localdate(),
                        "deadline": (
                            project_create_enquiry.preferred_time.date()
                            if project_create_enquiry.preferred_time
                            else None
                        ),
                        "payment_status": Project.PaymentStatus.UNPAID,
                        "priority": project_create_enquiry.priority,
                        "status": Project.Status.PENDING,
                        "enquiry_id": project_create_enquiry.pk,
                    }
                )
                if project_create_enquiry.budget:
                    try:
                        project_create_form.initial["budget"] = Decimal(
                            project_create_enquiry.budget
                        )
                    except InvalidOperation:
                        logger.warning(
                            "Client request %s contains a non-decimal budget",
                            project_create_enquiry.pk,
                        )

        chart_months = []
        cursor = date(parsed_start_date.year, parsed_start_date.month, 1)
        final_month = date(parsed_end_date.year, parsed_end_date.month, 1)
        while cursor <= final_month:
            chart_months.append((cursor.year, cursor.month))
            cursor = (
                date(cursor.year + 1, 1, 1)
                if cursor.month == 12
                else date(cursor.year, cursor.month + 1, 1)
            )
        month_labels = [
            date(year, month, 1).strftime("%b %Y") for year, month in chart_months
        ]
        revenue_map = {}
        expense_map = {}
        if can_view(Payment):
            revenue_rows = (
                Payment.objects.filter(
                    received_at__gte=parsed_start_date,
                    received_at__lte=parsed_end_date,
                )
                .values("received_at__year", "received_at__month")
                .annotate(amount=Sum("amount"))
            )
            revenue_map = {
                (row["received_at__year"], row["received_at__month"]): row["amount"]
                for row in revenue_rows
            }
        if can_view(Expense):
            expense_rows = (
                Expense.objects.filter(
                    incurred_at__gte=parsed_start_date,
                    incurred_at__lte=parsed_end_date,
                )
                .values("incurred_at__year", "incurred_at__month")
                .annotate(amount=Sum("amount"))
            )
            expense_map = {
                (row["incurred_at__year"], row["incurred_at__month"]): row["amount"]
                for row in expense_rows
            }
        chart_amounts = [
            max(
                revenue_map.get(month, Decimal("0.00")) or Decimal("0.00"),
                expense_map.get(month, Decimal("0.00")) or Decimal("0.00"),
            )
            for month in chart_months
        ]
        max_amount = max(chart_amounts, default=Decimal("0.00"))
        chart = []
        previous_revenue = None
        for index, month in enumerate(chart_months):
            revenue_amount = revenue_map.get(month, Decimal("0.00")) or Decimal("0.00")
            expense_amount = expense_map.get(month, Decimal("0.00")) or Decimal("0.00")
            revenue_growth = (
                round(
                    (revenue_amount - previous_revenue) * Decimal("100.0") / previous_revenue,
                    1,
                )
                if previous_revenue
                else None
            )
            chart.append(
                {
                    "label": month_labels[index],
                    "revenue": revenue_amount,
                    "expense": expense_amount,
                    "revenue_growth": revenue_growth,
                    "revenue_height": int(revenue_amount * 100 / max_amount) if max_amount else 0,
                    "expense_height": int(expense_amount * 100 / max_amount) if max_amount else 0,
                }
            )
            previous_revenue = revenue_amount

        search_query = request.GET.get("q", "").strip()[:100]
        search_results = []
        if search_query:
            for model in dashboard_models:
                model_admin = self._registry[model]
                if not model_admin.has_view_permission(request) or not model_admin.get_search_fields(request):
                    continue
                queryset, use_distinct = model_admin.get_search_results(
                    request, model_admin.get_queryset(request), search_query
                )
                if use_distinct:
                    queryset = queryset.distinct()
                for obj in queryset[:5]:
                    search_results.append(
                        {
                            "label": str(obj),
                            "model": model._meta.verbose_name,
                            "url": reverse(
                                f"{self.name}:{model._meta.app_label}_{model._meta.model_name}_change",
                                args=(obj.pk,),
                            ),
                        }
                    )
                    if len(search_results) >= 10:
                        break
                if len(search_results) >= 10:
                    break

        service_demand = []
        filtered_enquiries = None
        if can_view(Enquiry) and can_view(ServiceEntry):
            filtered_enquiries = Enquiry.objects.filter(
                created_at__date__range=(parsed_start_date, parsed_end_date)
            )
            service_categories = {
                name.casefold(): category
                for name, category in ServiceEntry.objects.values_list("name", "category")
            }
            category_counts = {}
            for row in filtered_enquiries.values("service").annotate(total=Count("pk")):
                category = service_categories.get(row["service"].casefold(), "Other")
                category_counts[category] = category_counts.get(category, 0) + row["total"]
            service_demand = [
                {"category": category, "count": count}
                for category, count in sorted(
                    category_counts.items(), key=lambda item: (-item[1], item[0])
                )[:5]
            ]
            largest_demand = max((item["count"] for item in service_demand), default=0)
            for item in service_demand:
                item["width"] = int(item["count"] * 100 / largest_demand) if largest_demand else 0

        enquiry_conversion = None
        if can_view(Enquiry):
            filtered_enquiries = Enquiry.objects.filter(
                created_at__date__range=(parsed_start_date, parsed_end_date)
            )
            enquiry_total = filtered_enquiries.count()
            converted_enquiries = filtered_enquiries.filter(client__isnull=False).count()
            enquiry_conversion = {
                "total": enquiry_total,
                "converted": converted_enquiries,
                "rate": round(converted_enquiries * 100 / enquiry_total, 1)
                if enquiry_total
                else 0,
            }

        client_growth_chart = []
        client_growth_has_data = False
        if can_view(Client):
            client_growth_rows = (
                Client.objects.filter(
                    created_at__date__range=(parsed_start_date, parsed_end_date)
                )
                .values("created_at__year", "created_at__month")
                .annotate(total=Count("pk"))
            )
            client_growth_map = {
                (row["created_at__year"], row["created_at__month"]): row["total"]
                for row in client_growth_rows
            }
            client_growth_has_data = bool(client_growth_map)
            largest_client_month = max(client_growth_map.values(), default=0)
            client_growth_chart = [
                {
                    "label": month_labels[index],
                    "count": client_growth_map.get(month, 0),
                    "height": int(client_growth_map.get(month, 0) * 100 / largest_client_month)
                    if largest_client_month
                    else 0,
                }
                for index, month in enumerate(chart_months)
            ]

        project_completion_chart = []
        if can_view(Project):
            project_completion_chart = [
                {"label": project.name, "progress": project.progress}
                for project in Project.objects.filter(
                    created_at__date__range=(parsed_start_date, parsed_end_date)
                ).order_by("-progress", "name")[:8]
            ]

        payment_status_chart = []
        payment_status_has_data = False
        if can_view(Invoice):
            payment_status_rows = (
                Invoice.objects.filter(
                    created_at__date__range=(parsed_start_date, parsed_end_date)
                )
                .values("status")
                .annotate(total=Count("pk"))
            )
            payment_status_counts = {
                row["status"]: row["total"] for row in payment_status_rows
            }
            payment_status_has_data = bool(payment_status_counts)
            payment_status_chart = [
                {"label": label, "count": payment_status_counts.get(value, 0)}
                for value, label in Invoice.Status.choices
            ]
            largest_payment_status = max(
                (item["count"] for item in payment_status_chart), default=0
            )
            for item in payment_status_chart:
                item["width"] = (
                    int(item["count"] * 100 / largest_payment_status)
                    if largest_payment_status
                    else 0
                )

        support_ticket_chart = []
        support_tickets_have_data = False
        if can_view(SupportTicket):
            ticket_rows = (
                SupportTicket.objects.filter(
                    created_at__date__range=(parsed_start_date, parsed_end_date)
                )
                .values("status")
                .annotate(total=Count("pk"))
            )
            ticket_counts = {row["status"]: row["total"] for row in ticket_rows}
            support_tickets_have_data = bool(ticket_counts)
            support_ticket_chart = [
                {"label": label, "count": ticket_counts.get(value, 0)}
                for value, label in SupportTicket.Status.choices
            ]
            largest_ticket_status = max(
                (item["count"] for item in support_ticket_chart), default=0
            )
            for item in support_ticket_chart:
                item["width"] = (
                    int(item["count"] * 100 / largest_ticket_status)
                    if largest_ticket_status
                    else 0
                )

        employee_workload = []
        if can_view(Employee) and can_view(EmployeeTask):
            employee_workload = list(
                EmployeeTask.objects.exclude(status=EmployeeTask.Status.DONE)
                .filter(assigned_to__isnull=False)
                .values("assigned_to__name")
                .annotate(task_count=Count("pk"))
                .order_by("-task_count", "assigned_to__name")[:5]
            )

        security_findings = []
        security_findings_have_data = False
        if can_view(SecurityReport):
            severity_counts = dict(
                SecurityReport.objects.filter(
                    uploaded_at__date__range=(parsed_start_date, parsed_end_date)
                )
                .values("severity")
                .annotate(total=Count("pk"))
                .values_list("severity", "total")
            )
            security_findings_have_data = bool(severity_counts)
            security_findings = [
                {"label": label, "count": severity_counts.get(value, 0)}
                for value, label in SecurityReport.Severity.choices
            ]
            largest_severity = max(
                (item["count"] for item in security_findings), default=0
            )
            for item in security_findings:
                item["width"] = (
                    int(item["count"] * 100 / largest_severity)
                    if largest_severity
                    else 0
                )

        record_count_by_app = {}
        for model in dashboard_models:
            if can_view(model):
                app_name = model._meta.app_config.verbose_name
                model_admin = self._registry[model]
                record_count_by_app[app_name] = (
                    record_count_by_app.get(app_name, 0)
                    + model_admin.get_queryset(request).count()
                )
        database_record_counts = [
            {"application": app_name, "records": count}
            for app_name, count in sorted(record_count_by_app.items())
        ]

        profile_role = AdminAccountProfile.objects.filter(user=request.user).values_list(
            "role", flat=True
        ).first()
        can_view_system_diagnostics = request.user.is_superuser or any(
            can_view(model) for model in (AdminActivity, get_user_model(), Group)
        )
        email_state = email_delivery_state()
        email_status = {
            "configured": "Configured · delivery not verified",
            "console": "Local console only",
            "pending": "Setup required",
        }[email_state]
        migration_executor = MigrationExecutor(connection)
        pending_migrations = len(
            migration_executor.migration_plan(migration_executor.loader.graph.leaf_nodes())
        )
        app_tables = len(connection.introspection.table_names())

        context = {
            "dashboard_stats": dashboard_stats,
            "dashboard_overview_stats": dashboard_overview_stats,
            "can_add_project": bool(
                self._registry.get(Project)
                and self._registry.get(Project).has_add_permission(request)
            ),
            "project_create_form": project_create_form,
            "project_create_enquiry": project_create_enquiry,
            "project_modal_open": project_modal_open,
            "quick_actions": quick_actions,
            "active_projects": active_projects,
            "project_kanban": project_kanban,
            "recent_security_reports": recent_security_reports,
            "dashboard_groups": dashboard_groups,
            "revenue_chart": chart,
            "revenue_has_data": any(
                (month["revenue"] or month["expense"]) for month in chart
            ),
            "can_view_financial_chart": can_view(Payment) or can_view(Expense),
            "date_from": parsed_start_date.isoformat(),
            "date_to": parsed_end_date.isoformat(),
            "dashboard_date_error": dashboard_date_error,
            "search_query": search_query,
            "search_results": search_results,
            "search_was_submitted": bool(search_query),
            "service_demand": service_demand,
            "enquiry_conversion": enquiry_conversion,
            "client_growth_chart": client_growth_chart,
            "client_growth_has_data": client_growth_has_data,
            "project_completion_chart": project_completion_chart,
            "payment_status_chart": payment_status_chart,
            "payment_status_has_data": payment_status_has_data,
            "support_ticket_chart": support_ticket_chart,
            "support_tickets_have_data": support_tickets_have_data,
            "employee_workload": employee_workload,
            "security_findings": security_findings,
            "security_findings_have_data": security_findings_have_data,
            "can_view_enquiries": can_view(Enquiry),
            "can_view_clients": can_view(Client),
            "can_view_projects": can_view(Project),
            "can_view_invoices": can_view(Invoice),
            "can_view_support_tickets": can_view(SupportTicket),
            "can_view_security_reports": can_view(SecurityReport),
            "can_view_service_demand": can_view(Enquiry) and can_view(ServiceEntry),
            "can_view_employee_workload": can_view(Employee) and can_view(EmployeeTask),
            "can_view_activity": can_view(AdminActivity),
            "can_view_notifications": can_view(AdminNotification),
            "can_view_database_overview": can_view_system_diagnostics,
            "dashboard_integration_status": {
                "Google Search Console": "Not connected",
                "Google Analytics": "Not connected",
                "Bing Webmaster": "Not connected",
                "Password reset email": email_status,
                "Two-factor authentication": "Not implemented",
                "Public content publishing": "Static website; not connected",
                "SEO publishing": "Static metadata; not connected",
                "Payment processing": "Manual records only",
                "Live chat": "Not connected",
            },
            "dashboard_security_monitoring_status": "Not implemented",
            "dashboard_email_status": email_status,
            "dashboard_refresh_date": now,
            "dashboard_role": profile_role or ("Superuser" if request.user.is_superuser else "Administrator"),
            "database_record_counts": database_record_counts,
            "database_overview": {
                "engine": (
                    "PostgreSQL"
                    if connection.vendor == "postgresql"
                    else connection.vendor.capitalize()
                ),
                "tables": app_tables,
                "connection_status": (
                    "Connected to PostgreSQL"
                    if connection.vendor == "postgresql"
                    else f"Connected to {connection.vendor.capitalize()}"
                ),
                "migration_status": "Up to date" if not pending_migrations else f"{pending_migrations} pending",
                "backup_status": "Not configured",
                "storage_status": "Persistence not verified",
                "deployment_status": (
                    "Render"
                    if os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                    else "Local or other"
                ),
                "application_health": "Request completed",
            },
            "recent_enquiries": (
                Enquiry.objects.select_related("assigned_to")[:6] if can_view(Enquiry) else []
            ),
            "recent_activity": (
                AdminActivity.objects.all()[:8] if can_view(AdminActivity) else []
            ),
            "recent_notifications": (
                AdminNotification.objects.filter(read_at__isnull=True)[:6]
                if can_view(AdminNotification)
                else []
            ),
            "unread_notification_count": (
                AdminNotification.objects.filter(read_at__isnull=True).count()
                if can_view(AdminNotification)
                else 0
            ),
        }
        if extra_context:
            context.update(extra_context)
        return super().index(request, context)
