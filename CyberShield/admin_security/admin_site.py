import hashlib
import hmac
from datetime import date, timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.admin import AdminSite
from django.db import connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models import Avg, Count, DecimalField, F, Sum, Value
from django.db.models.functions import Coalesce
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone

from .forms import AdminLoginForm
from .models import AdminAccountProfile, AdminLoginThrottle
from .views import email_delivery_state


MAX_FAILURES = 5
WINDOW = timedelta(minutes=15)
LOCKOUT = timedelta(minutes=15)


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

        now = timezone.localtime()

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
            active_projects = Project.objects.filter(status=Project.Status.ACTIVE).count()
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
                "Outstanding invoices",
                f"₹{pending_amount:,.2f}",
                Invoice,
                "Balance due",
            )
        if can_view(Employee):
            add_stat("Employees", Employee.objects.count(), Employee, "Staff records")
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
                "Project expenses",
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
                "Monthly net",
                f"₹{monthly_revenue - monthly_expenses:,.2f}",
                Payment,
                "Revenue less recorded expenses",
            )

        six_months = []
        month_labels = []
        for offset in range(5, -1, -1):
            month_index = now.month - 1 - offset
            year = now.year + month_index // 12
            month = month_index % 12 + 1
            six_months.append((year, month))
            month_labels.append(date(year, month, 1).strftime("%b %Y"))
        start_year, start_month = six_months[0]
        start_date = date(start_year, start_month, 1)
        revenue_map = {}
        expense_map = {}
        if can_view(Payment):
            revenue_rows = (
                Payment.objects.filter(received_at__gte=start_date)
                .values("received_at__year", "received_at__month")
                .annotate(amount=Sum("amount"))
            )
            revenue_map = {
                (row["received_at__year"], row["received_at__month"]): row["amount"]
                for row in revenue_rows
            }
        if can_view(Expense):
            expense_rows = (
                Expense.objects.filter(incurred_at__gte=start_date)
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
            for month in six_months
        ]
        max_amount = max(chart_amounts, default=Decimal("0.00"))
        chart = []
        for index, month in enumerate(six_months):
            revenue_amount = revenue_map.get(month, Decimal("0.00")) or Decimal("0.00")
            expense_amount = expense_map.get(month, Decimal("0.00")) or Decimal("0.00")
            chart.append(
                {
                    "label": month_labels[index],
                    "revenue": revenue_amount,
                    "expense": expense_amount,
                    "revenue_height": int(revenue_amount * 100 / max_amount) if max_amount else 0,
                    "expense_height": int(expense_amount * 100 / max_amount) if max_amount else 0,
                }
            )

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
        if can_view(Enquiry) and can_view(ServiceEntry):
            service_categories = {
                name.casefold(): category
                for name, category in ServiceEntry.objects.values_list("name", "category")
            }
            category_counts = {}
            for row in Enquiry.objects.values("service").annotate(total=Count("pk")):
                category = service_categories.get(row["service"].casefold(), "Other")
                category_counts[category] = category_counts.get(category, 0) + row["total"]
            service_demand = [
                {"category": category, "count": count}
                for category, count in sorted(
                    category_counts.items(), key=lambda item: (-item[1], item[0])
                )[:5]
            ]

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
        if can_view(SecurityReport):
            severity_counts = dict(
                SecurityReport.objects.values("severity")
                .annotate(total=Count("pk"))
                .values_list("severity", "total")
            )
            security_findings = [
                {"label": label, "count": severity_counts.get(value, 0)}
                for value, label in SecurityReport.Severity.choices
            ]

        profile_role = AdminAccountProfile.objects.filter(user=request.user).values_list(
            "role", flat=True
        ).first()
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
            "dashboard_groups": dashboard_groups,
            "revenue_chart": chart,
            "revenue_has_data": any(
                (month["revenue"] or month["expense"]) for month in chart
            ),
            "can_view_financial_chart": can_view(Payment) or can_view(Expense),
            "search_query": search_query,
            "search_results": search_results,
            "search_was_submitted": bool(search_query),
            "service_demand": service_demand,
            "employee_workload": employee_workload,
            "security_findings": security_findings,
            "can_view_enquiries": can_view(Enquiry),
            "can_view_activity": can_view(AdminActivity),
            "can_view_notifications": can_view(AdminNotification),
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
            "dashboard_email_status": email_status,
            "dashboard_refresh_date": now,
            "dashboard_role": profile_role or ("Superuser" if request.user.is_superuser else "Administrator"),
            "database_overview": {
                "engine": connection.vendor,
                "tables": app_tables,
                "migration_status": "Up to date" if not pending_migrations else f"{pending_migrations} pending",
                "backup_status": "Not reported by this application",
                "storage_status": "Not reported by this application",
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
