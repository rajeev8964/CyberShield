import hashlib
import hmac
from datetime import date, timedelta
from decimal import Decimal

from django.conf import settings
from django.contrib.admin import AdminSite
from django.db import transaction
from django.db.models import DecimalField, F, Sum, Value
from django.db.models.functions import Coalesce
from django.shortcuts import render
from django.utils import timezone

from .forms import AdminLoginForm
from .models import AdminLoginThrottle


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
            CallbackRequest,
            Client,
            Employee,
            Enquiry,
            Expense,
            AdminNotification,
            InternshipApplication,
            Invoice,
            MeetingRequest,
            Payment,
            Project,
            SecurityReport,
            SupportTicket,
            AdminActivity,
        )

        now = timezone.localtime()
        revenue = Payment.objects.aggregate(
            amount=Coalesce(Sum("amount"), Value(Decimal("0.00")))
        )["amount"]
        monthly_revenue = Payment.objects.filter(
            received_at__year=now.year,
            received_at__month=now.month,
        ).aggregate(amount=Coalesce(Sum("amount"), Value(Decimal("0.00"))))["amount"]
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
        revenue_rows = (
            Payment.objects.filter(received_at__gte=start_date)
            .values("received_at__year", "received_at__month")
            .annotate(amount=Sum("amount"))
        )
        revenue_map = {
            (row["received_at__year"], row["received_at__month"]): row["amount"]
            for row in revenue_rows
        }
        chart_amounts = [revenue_map.get(month, Decimal("0.00")) for month in six_months]
        max_amount = max(chart_amounts, default=Decimal("0.00"))
        chart = [
            {
                "label": month_labels[index],
                "amount": amount,
                "height": int(amount * 100 / max_amount) if max_amount else 0,
            }
            for index, amount in enumerate(chart_amounts)
        ]
        context = {
            "dashboard_stats": [
                ("Total clients", Client.objects.count()),
                ("Total enquiries", Enquiry.objects.count()),
                ("New enquiries", Enquiry.objects.filter(status=Enquiry.Status.NEW).count()),
                ("Active projects", Project.objects.filter(status=Project.Status.ACTIVE).count()),
                ("Completed projects", Project.objects.filter(status=Project.Status.COMPLETED).count()),
                (
                    "Pending projects",
                    Project.objects.filter(
                        status__in=[Project.Status.PLANNED, Project.Status.PENDING, Project.Status.ON_HOLD]
                    ).count(),
                ),
                ("Pending payments", f"₹{pending_amount:,.2f}"),
                ("Total revenue", f"₹{revenue:,.2f}"),
                ("Monthly revenue", f"₹{monthly_revenue:,.2f}"),
                ("Employees", Employee.objects.count()),
                ("Internship applications", InternshipApplication.objects.count()),
                (
                    "Open support tickets",
                    SupportTicket.objects.exclude(
                        status__in=[SupportTicket.Status.RESOLVED, SupportTicket.Status.CLOSED]
                    ).count(),
                ),
                (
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
                ),
                (
                    "Upcoming meetings",
                    MeetingRequest.objects.filter(
                        preferred_at__gte=now,
                        status__in=[MeetingRequest.Status.PENDING, MeetingRequest.Status.CONFIRMED],
                    ).count(),
                ),
                ("Callback requests", CallbackRequest.objects.filter(status=CallbackRequest.Status.PENDING).count()),
                ("Security reports", SecurityReport.objects.count()),
                (
                    "Project expenses",
                    f"₹{Expense.objects.aggregate(amount=Coalesce(Sum('amount'), Value(Decimal('0.00'))))['amount']:,.2f}",
                ),
            ],
            "revenue_chart": chart,
            "revenue_has_data": any(chart_amounts),
            "dashboard_integration_status": {
                "Google Search Console": "Not connected",
                "Google Analytics": "Not connected",
                "Bing Webmaster": "Not connected",
                "SMTP email": "Connected" if settings.EMAIL_HOST else "Not configured",
                "Two-factor authentication": "Not implemented",
                "Public content publishing": "Static website; not connected",
                "SEO publishing": "Static metadata; not connected",
                "Payment processing": "Manual records only",
                "Live chat": "Not connected",
            },
            "dashboard_refresh_date": now,
            "recent_enquiries": Enquiry.objects.select_related("assigned_to")[:6],
            "recent_activity": AdminActivity.objects.all()[:8],
            "recent_notifications": AdminNotification.objects.filter(read_at__isnull=True)[:6],
            "unread_notification_count": AdminNotification.objects.filter(
                read_at__isnull=True
            ).count(),
        }
        if extra_context:
            context.update(extra_context)
        return super().index(request, context)
