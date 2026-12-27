import csv

from django import forms
from django.contrib import admin
from django.db import models, transaction
from django.db.models import Count
from django.http import HttpResponse
from django.urls import reverse
from django.utils.html import format_html
from django.utils import timezone

from .models import (
    AdminActivity,
    AdminNotification,
    Attendance,
    BlogPost,
    CallbackRequest,
    CaseStudy,
    Client,
    CompanyProfile,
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
    PricingEntry,
    Project,
    ProjectDocument,
    SecurityReport,
    SEOEntry,
    ServiceEntry,
    SupportTicket,
    TicketReply,
)


def _csv_value(value):
    value = "" if value is None else str(value)
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def export_selected_csv(model_admin, request, queryset):
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{model_admin.model._meta.model_name}.csv"'
    writer = csv.writer(response)
    fields = model_admin.export_fields
    writer.writerow(fields)
    for record in queryset.iterator():
        writer.writerow([_csv_value(getattr(record, field)) for field in fields])
    return response


export_selected_csv.short_description = "Export selected records as CSV"


class PrivateFileInput(forms.FileInput):
    pass


class AuditedModelAdmin(admin.ModelAdmin):
    formfield_overrides = {models.FileField: {"widget": PrivateFileInput}}
    list_per_page = 25
    save_on_top = True

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="update" if change else "create",
            object_type=obj._meta.label,
            object_id=str(obj.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )

    def delete_model(self, request, obj):
        object_type = obj._meta.label
        object_id = str(obj.pk)
        super().delete_model(request, obj)
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="delete",
            object_type=object_type,
            object_id=object_id,
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )

    def delete_queryset(self, request, queryset):
        events = [
            AdminActivity(
                user=request.user.get_username(),
                action="delete",
                object_type=obj._meta.label,
                object_id=str(obj.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            for obj in queryset.only("pk").iterator()
        ]
        super().delete_queryset(request, queryset)
        AdminActivity.objects.bulk_create(events, batch_size=500)


class ProjectInline(admin.TabularInline):
    model = Project
    fields = ("name", "status", "progress", "deadline")
    readonly_fields = fields
    extra = 0
    can_delete = False


class InvoiceInline(admin.TabularInline):
    model = Invoice
    fields = ("number", "total_amount", "currency", "status", "due_at")
    readonly_fields = fields
    extra = 0
    can_delete = False


@admin.register(Client)
class ClientAdmin(AuditedModelAdmin):
    list_display = ("name", "company", "email", "status", "project_count", "created_at")
    list_filter = ("status", "created_at")
    search_fields = ("name", "company", "email", "phone")
    actions = ("archive_clients",)
    inlines = (ProjectInline, InvoiceInline)

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_project_count=Count("projects", distinct=True))

    @admin.display(description="Projects", ordering="_project_count")
    def project_count(self, obj):
        return obj._project_count

    @admin.action(description="Archive selected clients")
    def archive_clients(self, request, queryset):
        events = [
            AdminActivity(
                user=request.user.get_username(),
                action="archive",
                object_type=Client._meta.label,
                object_id=str(client_id),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )
            for client_id in queryset.values_list("pk", flat=True).iterator()
        ]
        queryset.update(status=Client.Status.ARCHIVED)
        AdminActivity.objects.bulk_create(events, batch_size=500)

@admin.register(Enquiry)
class EnquiryAdmin(AuditedModelAdmin):
    list_display = (
        "reference", "full_name", "email", "request_type", "service", "status",
        "priority", "assigned_to", "created_at", "request_actions",
    )
    list_filter = ("status", "request_type", "priority", "authorized", "created_at")
    search_fields = ("reference", "full_name", "email", "phone", "service", "subject", "message")
    readonly_fields = ("reference", "created_at", "updated_at")
    autocomplete_fields = ("client", "assigned_to")
    export_fields = (
        "reference",
        "full_name",
        "email",
        "phone",
        "request_type",
        "service",
        "status",
        "priority",
        "created_at",
    )
    actions = (
        export_selected_csv,
        "accept_requests",
        "reject_requests",
        "convert_requests",
    )

    @admin.display(description="Actions")
    def request_actions(self, obj):
        accept_url = reverse(
            "admin:dashboard_enquiry_action",
            args=(obj.pk, "accept"),
        )
        reject_url = reverse(
            "admin:dashboard_enquiry_action",
            args=(obj.pk, "reject"),
        )
        convert_url = reverse(
            "admin:dashboard_enquiry_action",
            args=(obj.pk, "convert"),
        )
        project_url = reverse(
            "admin:dashboard_enquiry_action",
            args=(obj.pk, "create_project"),
        )
        return format_html(
            '<button type="button" class="cs-request-action" '
            'data-cs-enquiry-action="accept" data-cs-action-url="{}">Accept</button>'
            '<button type="button" class="cs-request-action" '
            'data-cs-enquiry-action="reject" data-cs-action-url="{}">Reject</button>'
            '<button type="button" class="cs-request-action" '
            'data-cs-enquiry-action="convert" data-cs-action-url="{}">Convert</button>'
            '<button type="button" class="cs-request-action" '
            'data-cs-enquiry-action="create_project" data-cs-action-url="{}">'
            "Create project</button>",
            accept_url,
            reject_url,
            convert_url,
            project_url,
        )

    @admin.action(description="Accept selected requests")
    def accept_requests(self, request, queryset):
        ids = list(queryset.values_list("pk", flat=True))
        queryset.update(status=Enquiry.Status.ACCEPTED, updated_at=timezone.now())
        AdminActivity.objects.bulk_create(
            [
                AdminActivity(
                    user=request.user.get_username(),
                    action="accept",
                    object_type=Enquiry._meta.label,
                    object_id=str(enquiry_id),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for enquiry_id in ids
            ],
            batch_size=500,
        )

    @admin.action(description="Reject selected requests")
    def reject_requests(self, request, queryset):
        ids = list(queryset.values_list("pk", flat=True))
        queryset.update(status=Enquiry.Status.REJECTED, updated_at=timezone.now())
        AdminActivity.objects.bulk_create(
            [
                AdminActivity(
                    user=request.user.get_username(),
                    action="reject",
                    object_type=Enquiry._meta.label,
                    object_id=str(enquiry_id),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for enquiry_id in ids
            ],
            batch_size=500,
        )

    @admin.action(description="Convert selected requests to clients")
    def convert_requests(self, request, queryset):
        with transaction.atomic():
            for enquiry in queryset.select_for_update():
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
                    action="convert",
                    object_type=Enquiry._meta.label,
                    object_id=str(enquiry.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )


class TicketReplyInline(admin.TabularInline):
    model = TicketReply
    extra = 0
    fields = ("author", "message", "is_internal", "created_at")
    readonly_fields = ("created_at",)


@admin.register(SupportTicket)
class SupportTicketAdmin(AuditedModelAdmin):
    list_display = ("reference", "subject", "client", "priority", "status", "assigned_to", "created_at")
    list_filter = ("priority", "status", "created_at")
    search_fields = ("reference", "subject", "message", "client__name", "client__email")
    autocomplete_fields = ("client", "enquiry", "assigned_to")
    readonly_fields = ("reference", "created_at", "updated_at")
    inlines = (TicketReplyInline,)


@admin.register(MeetingRequest)
class MeetingRequestAdmin(AuditedModelAdmin):
    list_display = ("enquiry", "preferred_at", "status", "confirmed_at")
    list_filter = ("status", "preferred_at")
    search_fields = ("enquiry__reference", "enquiry__full_name", "enquiry__email")
    readonly_fields = ("created_at",)


@admin.register(CallbackRequest)
class CallbackRequestAdmin(AuditedModelAdmin):
    list_display = ("enquiry", "status", "requested_at", "scheduled_at")
    list_filter = ("status", "requested_at")
    search_fields = ("enquiry__reference", "enquiry__full_name", "enquiry__phone")
    readonly_fields = ("requested_at",)


@admin.register(Project)
class ProjectAdmin(AuditedModelAdmin):
    list_display = (
        "name",
        "client",
        "service_category",
        "status",
        "priority",
        "budget",
        "payment_status",
        "progress_display",
        "deadline",
    )
    list_filter = (
        "status",
        "service_category",
        "priority",
        "payment_status",
        "deadline",
    )
    search_fields = ("name", "client__name", "client__company", "requirements")
    autocomplete_fields = ("client",)
    filter_horizontal = ("employees",)
    readonly_fields = ("created_at", "updated_at")

    @admin.display(description="Progress", ordering="progress")
    def progress_display(self, obj):
        return format_html(
            '<progress max="100" value="{}">{}</progress> {}%',
            obj.progress,
            obj.progress,
            obj.progress,
        )


@admin.register(ProjectDocument)
class ProjectDocumentAdmin(AuditedModelAdmin):
    list_display = ("title", "project", "uploaded_at", "uploaded_by", "secure_download")
    search_fields = ("title", "project__name", "project__client__name")
    readonly_fields = ("uploaded_at", "uploaded_by", "secure_download")
    autocomplete_fields = ("project",)
    fields = ("project", "title", "file", "secure_download", "uploaded_at", "uploaded_by")

    @admin.display(description="Private file")
    def secure_download(self, obj):
        if not obj.pk or not obj.file:
            return "—"
        return format_html(
            '<a href="{}">Download through authenticated admin</a>',
            reverse("private-download", args=("project-document", obj.pk)),
        )

    def save_model(self, request, obj, form, change):
        if not change and not obj.uploaded_by_id:
            obj.uploaded_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(EmployeeTask)
class EmployeeTaskAdmin(AuditedModelAdmin):
    list_display = ("title", "project", "assigned_to", "status", "due_at")
    list_filter = ("status", "due_at")
    search_fields = ("title", "description", "project__name", "assigned_to__name")
    autocomplete_fields = ("project", "assigned_to")
    readonly_fields = ("created_at", "updated_at")


class PaymentInline(admin.TabularInline):
    model = Payment
    fields = ("amount", "received_at", "reference", "method", "recorded_by")
    readonly_fields = ("recorded_by",)
    extra = 0


@admin.register(Invoice)
class InvoiceAdmin(AuditedModelAdmin):
    list_display = (
        "number",
        "client",
        "project",
        "total_amount",
        "balance",
        "status",
        "due_at",
        "pdf_download",
    )
    list_filter = ("status", "currency", "due_at")
    search_fields = ("number", "client__name", "client__company", "project__name")
    autocomplete_fields = ("client", "project")
    readonly_fields = ("created_at", "balance")
    export_fields = ("number", "client", "total_amount", "currency", "status", "issued_at", "due_at")
    actions = (export_selected_csv,)
    inlines = (PaymentInline,)

    @admin.display(description="Balance due")
    def balance(self, obj):
        return obj.balance_due

    @admin.display(description="PDF")
    def pdf_download(self, obj):
        if not obj.pk:
            return "—"
        return format_html(
            '<a href="{}">Download PDF</a>',
            reverse("invoice-pdf", args=(obj.pk,)),
        )


@admin.register(Payment)
class PaymentAdmin(AuditedModelAdmin):
    list_display = ("invoice", "amount", "received_at", "reference", "method", "recorded_by")
    list_filter = ("received_at", "method")
    search_fields = ("invoice__number", "invoice__client__name", "reference")
    autocomplete_fields = ("invoice",)
    readonly_fields = ("recorded_by",)
    export_fields = ("invoice", "amount", "received_at", "reference", "method")
    actions = (export_selected_csv,)

    def save_model(self, request, obj, form, change):
        if not change and not obj.recorded_by_id:
            obj.recorded_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(Expense)
class ExpenseAdmin(AuditedModelAdmin):
    list_display = ("description", "project", "amount", "incurred_at", "recorded_by")
    list_filter = ("incurred_at",)
    search_fields = ("description", "project__name", "notes")
    autocomplete_fields = ("project",)
    readonly_fields = ("recorded_by",)

    def save_model(self, request, obj, form, change):
        if not change and not obj.recorded_by_id:
            obj.recorded_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(Employee)
class EmployeeAdmin(AuditedModelAdmin):
    list_display = (
        "employee_id",
        "name",
        "email",
        "department",
        "designation",
        "role",
        "status",
        "user",
        "joined_at",
    )
    list_filter = ("department", "role", "status")
    search_fields = ("employee_id", "name", "email", "phone", "department", "designation")
    autocomplete_fields = ("user",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(Attendance)
class AttendanceAdmin(AuditedModelAdmin):
    list_display = (
        "date",
        "employee",
        "status",
        "check_in",
        "check_out",
        "updated_at",
    )
    list_filter = ("status", "date")
    search_fields = ("employee__employee_id", "employee__name", "notes")
    autocomplete_fields = ("employee",)
    readonly_fields = ("created_at", "updated_at")


@admin.register(SecurityReport)
class SecurityReportAdmin(AuditedModelAdmin):
    list_display = ("title", "client", "report_type", "severity", "remediation_status", "uploaded_at", "secure_download")
    list_filter = ("severity", "remediation_status", "report_type", "uploaded_at")
    search_fields = ("title", "client__name", "project__name")
    autocomplete_fields = ("client", "project")
    readonly_fields = ("uploaded_at", "uploaded_by", "secure_download")
    fields = ("client", "project", "title", "report_type", "severity", "remediation_status", "file", "secure_download", "uploaded_at", "uploaded_by")

    @admin.display(description="Private report")
    def secure_download(self, obj):
        if not obj.pk or not obj.file:
            return "—"
        return format_html(
            '<a href="{}">Download securely</a>',
            reverse("private-download", args=("security-report", obj.pk)),
        )

    def save_model(self, request, obj, form, change):
        if not change and not obj.uploaded_by_id:
            obj.uploaded_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(InternshipApplication)
class InternshipApplicationAdmin(AuditedModelAdmin):
    list_display = ("name", "email", "position", "status", "applied_at", "interview_at")
    list_filter = ("status", "position", "applied_at")
    search_fields = ("name", "email", "phone", "position")
    readonly_fields = ("applied_at", "secure_download")
    fields = ("name", "email", "phone", "position", "resume", "secure_download", "status", "interview_at", "notes", "applied_at")

    @admin.display(description="Private resume")
    def secure_download(self, obj):
        if not obj.pk or not obj.resume:
            return "—"
        return format_html(
            '<a href="{}">Download securely</a>',
            reverse("private-download", args=("resume", obj.pk)),
        )


@admin.register(ServiceEntry)
class ServiceEntryAdmin(AuditedModelAdmin):
    list_display = ("name", "category", "is_active", "display_order")
    list_filter = ("category", "is_active")
    search_fields = ("name", "category", "description")


@admin.register(PricingEntry)
class PricingEntryAdmin(AuditedModelAdmin):
    list_display = ("name", "service", "price", "billing_period", "is_active")
    list_filter = ("billing_period", "is_active")
    search_fields = ("name", "service__name")
    autocomplete_fields = ("service",)


@admin.register(BlogPost)
class BlogPostAdmin(AuditedModelAdmin):
    list_display = ("title", "slug", "status", "published_at", "updated_at")
    list_filter = ("status", "published_at")
    search_fields = ("title", "summary", "body")
    prepopulated_fields = {"slug": ("title",)}
    readonly_fields = ("created_at", "updated_at")


@admin.register(PortfolioEntry)
class PortfolioEntryAdmin(AuditedModelAdmin):
    list_display = ("title", "public_url", "is_published", "display_order")
    list_filter = ("is_published",)
    search_fields = ("title", "summary")


@admin.register(CaseStudy)
class CaseStudyAdmin(AuditedModelAdmin):
    list_display = ("title", "is_published", "created_at")
    list_filter = ("is_published", "created_at")
    search_fields = ("title", "summary", "details")
    readonly_fields = ("created_at",)


@admin.register(FAQEntry)
class FAQEntryAdmin(AuditedModelAdmin):
    list_display = ("question", "is_published", "display_order")
    list_filter = ("is_published",)
    search_fields = ("question", "answer")


@admin.register(LegalPage)
class LegalPageAdmin(AuditedModelAdmin):
    list_display = ("title", "slug", "updated_at")
    search_fields = ("title", "slug", "body")
    prepopulated_fields = {"slug": ("title",)}
    readonly_fields = ("updated_at",)


@admin.register(SEOEntry)
class SEOEntryAdmin(AuditedModelAdmin):
    list_display = ("path", "title", "updated_at")
    search_fields = ("path", "title", "description", "canonical_url")
    readonly_fields = ("updated_at",)


@admin.register(CompanyProfile)
class CompanyProfileAdmin(AuditedModelAdmin):
    list_display = ("name", "email", "phone", "updated_at")
    search_fields = ("name", "email", "phone", "address")
    readonly_fields = ("updated_at",)


@admin.register(AdminActivity)
class AdminActivityAdmin(AuditedModelAdmin):
    list_display = ("created_at", "user", "action", "object_type", "object_id", "ip_address")
    list_filter = ("action", "created_at")
    search_fields = ("user", "object_type", "object_id", "ip_address")
    readonly_fields = ("user", "action", "object_type", "object_id", "ip_address", "created_at")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(AdminNotification)
class AdminNotificationAdmin(AuditedModelAdmin):
    list_display = ("created_at", "title", "message", "read_at")
    list_filter = ("read_at", "created_at")
    search_fields = ("title", "message", "enquiry__reference", "enquiry__email")
    readonly_fields = ("enquiry", "title", "message", "admin_url", "created_at", "read_at")
    actions = ("mark_notifications_read",)

    def has_add_permission(self, request):
        return False

    @admin.action(description="Mark selected notifications as read")
    def mark_notifications_read(self, request, queryset):
        unread = queryset.filter(read_at__isnull=True)
        notification_ids = list(unread.values_list("pk", flat=True))
        unread.update(read_at=timezone.now())
        AdminActivity.objects.bulk_create(
            [
                AdminActivity(
                    user=request.user.get_username(),
                    action="mark_read",
                    object_type=AdminNotification._meta.label,
                    object_id=str(notification_id),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for notification_id in notification_ids
            ],
            batch_size=500,
        )


@admin.register(TicketReply)
class TicketReplyAdmin(AuditedModelAdmin):
    list_display = ("ticket", "author", "is_internal", "created_at")
    list_filter = ("is_internal", "created_at")
    search_fields = ("ticket__reference", "message", "author__username")
    readonly_fields = ("created_at",)
