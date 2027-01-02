import csv

from django import forms
from django.contrib import admin
from django.contrib.auth import get_user_model
from django.contrib.auth.admin import GroupAdmin, UserAdmin
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied
from django.db import models, transaction
from django.db.models import Count
from django.http import HttpResponse
from django.urls import reverse
from django.utils.html import format_html
from django.utils import timezone

from .models import (
    AdminActivity,
    BlogPost,
    CallbackRequest,
    CaseStudy,
    Client,
    ClientFeedback,
    CompanyProfile,
    Employee,
    EmployeeTask,
    Enquiry,
    ExecutiveNotification,
    Expense,
    FAQEntry,
    InternshipApplication,
    Invoice,
    LeadImport,
    LegalPage,
    MeetingRequest,
    Payment,
    PortfolioEntry,
    PasswordSecurityEvent,
    PricingEntry,
    Project,
    ProjectDocument,
    SecurityReport,
    SEOEntry,
    ServiceEntry,
    SupportTicket,
    TicketReply,
)

from admin_security.forms import AdminAuthenticationForm

admin.site.login_form = AdminAuthenticationForm


class ProtectedUserAdmin(UserAdmin):
    def has_module_permission(self, request):
        return request.user.is_superuser

    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_add_permission(self, request):
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser

    def save_model(self, request, obj, form, change):
        if change:
            previous = type(obj)._default_manager.get(pk=obj.pk)
            if (
                previous.is_active
                and previous.is_superuser
                and (not obj.is_active or not obj.is_superuser)
                and type(obj)._default_manager.filter(
                    is_active=True,
                    is_superuser=True,
                ).count() <= 1
            ):
                raise PermissionDenied("The last active superuser cannot be demoted or suspended.")
        super().save_model(request, obj, form, change)
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="user_update" if change else "user_create",
            object_type="auth.user",
            object_id=str(obj.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )

    def delete_model(self, request, obj):
        if obj.is_active and obj.is_superuser and type(obj)._default_manager.filter(
            is_active=True,
            is_superuser=True,
        ).count() <= 1:
            raise PermissionDenied("The last active superuser cannot be deleted.")
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="user_delete",
            object_type="auth.user",
            object_id=str(obj.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        User = queryset.model
        active_superusers = User._default_manager.filter(
            is_active=True,
            is_superuser=True,
        ).count()
        selected = queryset.filter(is_active=True, is_superuser=True).count()
        if active_superusers - selected < 1:
            raise PermissionDenied("At least one active superuser must remain.")
        AdminActivity.objects.bulk_create(
            [
                AdminActivity(
                    user=request.user.get_username(),
                    action="user_delete",
                    object_type="auth.user",
                    object_id=str(user_id),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for user_id in queryset.values_list("pk", flat=True)
            ]
        )
        super().delete_queryset(request, queryset)


class ProtectedGroupAdmin(GroupAdmin):
    def has_module_permission(self, request):
        return request.user.is_superuser

    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_add_permission(self, request):
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        AdminActivity.objects.create(
            user=request.user.get_username(),
            action="role_update" if change else "role_create",
            object_type="auth.group",
            object_id=str(obj.pk),
            ip_address=request.META.get("REMOTE_ADDR") or None,
        )

    def save_related(self, request, form, formsets, change):
        before = set(
            form.instance.permissions.values_list("pk", flat=True)
        ) if change else set()
        super().save_related(request, form, formsets, change)
        after = set(form.instance.permissions.values_list("pk", flat=True))
        if before != after:
            AdminActivity.objects.create(
                user=request.user.get_username(),
                action="role_permissions_changed",
                object_type="auth.group",
                object_id=str(form.instance.pk),
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )


admin.site.unregister(get_user_model())
admin.site.register(get_user_model(), ProtectedUserAdmin)
admin.site.unregister(Group)
admin.site.register(Group, ProtectedGroupAdmin)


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
    list_display = (
        "client_id",
        "name",
        "company",
        "email",
        "status",
        "source",
        "created_by_employee",
        "approval_status",
        "project_count",
        "created_at",
    )
    list_filter = ("status", "source", "approval_status", "created_at")
    search_fields = ("name", "company", "email", "phone")
    actions = ("archive_clients", "restore_clients")
    inlines = (ProjectInline, InvoiceInline)

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        previous_status = (
            Client.objects.filter(pk=obj.pk).values_list("status", flat=True).first()
            if change
            else None
        )
        if (
            previous_status != Client.Status.ARCHIVED
            and obj.status == Client.Status.ARCHIVED
        ):
            obj.status_before_archive = previous_status or Client.Status.PROSPECT
        elif (
            previous_status == Client.Status.ARCHIVED
            and obj.status != Client.Status.ARCHIVED
        ):
            obj.status_before_archive = ""
        super().save_model(request, obj, form, change)
        obj.sync_calling_records()
        for employee_id in obj.calling_requests.values_list(
            "executive_id", flat=True
        ).distinct():
            ExecutiveNotification.objects.create(
                employee_id=employee_id,
                title="Client information updated",
                message=f"Administrator updated shared client record {obj.client_id}.",
                record_url=reverse("crm:clients"),
            )

    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_project_count=Count("projects", distinct=True))

    @admin.display(description="Projects", ordering="_project_count")
    def project_count(self, obj):
        return obj._project_count

    @admin.action(description="Archive selected clients")
    def archive_clients(self, request, queryset):
        with transaction.atomic():
            for client in queryset.select_for_update():
                if client.status == Client.Status.ARCHIVED:
                    continue
                client.status_before_archive = client.status
                client.status = Client.Status.ARCHIVED
                client.save(update_fields=["status", "status_before_archive", "updated_at"])
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="staff_client_archived",
                    object_type=Client._meta.label,
                    object_id=str(client.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for employee_id in client.calling_requests.values_list(
                    "executive_id", flat=True
                ).distinct():
                    ExecutiveNotification.objects.create(
                        employee_id=employee_id,
                        title="Client record archived",
                        message=f"Administrator archived client {client.client_id}.",
                        record_url=reverse("crm:clients"),
                    )

    @admin.action(description="Restore selected archived clients")
    def restore_clients(self, request, queryset):
        with transaction.atomic():
            for client in queryset.select_for_update().filter(
                status=Client.Status.ARCHIVED
            ):
                client.status = (
                    client.status_before_archive
                    if client.status_before_archive in Client.Status.values
                    and client.status_before_archive != Client.Status.ARCHIVED
                    else Client.Status.PROSPECT
                )
                client.status_before_archive = ""
                client.save(update_fields=["status", "status_before_archive", "updated_at"])
                AdminActivity.objects.create(
                    user=request.user.get_username(),
                    action="staff_client_restored",
                    object_type=Client._meta.label,
                    object_id=str(client.pk),
                    ip_address=request.META.get("REMOTE_ADDR") or None,
                )
                for employee_id in client.calling_requests.values_list(
                    "executive_id", flat=True
                ).distinct():
                    ExecutiveNotification.objects.create(
                        employee_id=employee_id,
                        title="Client record restored",
                        message=f"Administrator restored client {client.client_id}.",
                        record_url=reverse("crm:clients"),
                    )

@admin.register(Enquiry)
class EnquiryAdmin(AuditedModelAdmin):
    list_display = (
        "reference", "full_name", "email", "request_type", "service", "status",
        "priority", "assigned_to", "created_at",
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
    actions = (export_selected_csv,)


@admin.register(ClientFeedback)
class ClientFeedbackAdmin(AuditedModelAdmin):
    list_display = (
        "client_name",
        "company",
        "email",
        "service",
        "rating",
        "verified",
        "status",
        "created_at",
    )
    list_filter = ("status", "verified", "rating", "created_at")
    search_fields = (
        "client_name",
        "company",
        "email",
        "service",
        "project_reference",
        "feedback",
    )
    readonly_fields = ("idempotency_key", "created_at", "updated_at")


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
        "project_code",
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

    def has_delete_permission(self, request, obj=None):
        return False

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
    can_delete = False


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
    )
    list_filter = ("status", "currency", "due_at")
    search_fields = ("number", "client__name", "client__company", "project__name")
    autocomplete_fields = ("client", "project")
    readonly_fields = ("created_at", "balance")
    export_fields = ("number", "client", "total_amount", "currency", "status", "issued_at", "due_at")
    actions = (export_selected_csv,)
    inlines = (PaymentInline,)

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.display(description="Balance due")
    def balance(self, obj):
        return obj.balance_due


@admin.register(Payment)
class PaymentAdmin(AuditedModelAdmin):
    list_display = ("invoice", "amount", "received_at", "reference", "method", "verified", "recorded_by")
    list_filter = ("received_at", "method", "verified")
    search_fields = ("invoice__number", "invoice__client__name", "reference")
    autocomplete_fields = ("invoice",)
    readonly_fields = ("recorded_by", "verified_by", "verified_at")
    export_fields = ("invoice", "amount", "received_at", "reference", "method", "verified")
    actions = (export_selected_csv,)

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        if not change and not obj.recorded_by_id:
            obj.recorded_by = request.user
        was_verified = (
            type(obj)._default_manager.filter(pk=obj.pk)
            .values_list("verified", flat=True)
            .first()
            if change else False
        )
        if obj.verified and not was_verified:
            obj.verified_by = request.user
            obj.verified_at = timezone.now()
        elif not obj.verified:
            obj.verified_by = None
            obj.verified_at = None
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
    class EmployeeAdminForm(forms.ModelForm):
        class Meta:
            model = Employee
            fields = "__all__"

        def clean_user(self):
            user = self.cleaned_data.get("user")
            if (
                user
                and self.cleaned_data.get("role") == Employee.Role.CALLING_EXECUTIVE
                and (user.is_staff or user.is_superuser)
            ):
                raise forms.ValidationError(
                    "A privileged Django account cannot be linked to a calling executive."
                )
            return user

    form = EmployeeAdminForm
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

    def has_delete_permission(self, request, obj=None):
        return False

    def save_model(self, request, obj, form, change):
        previous_status = (
            type(obj)._default_manager.filter(pk=obj.pk)
            .values_list("status", flat=True)
            .first()
            if change
            else None
        )
        super().save_model(request, obj, form, change)
        if obj.user_id and obj.role == Employee.Role.CALLING_EXECUTIVE:
            obj.user.is_active = obj.status == Employee.Status.ACTIVE
            obj.user.save(update_fields=["is_active"])
        if (
            obj.role == Employee.Role.CALLING_EXECUTIVE
            and previous_status is not None
            and previous_status != obj.status
        ):
            kind = (
                PasswordSecurityEvent.Kind.ACCOUNT_SUSPENDED
                if obj.status in (Employee.Status.SUSPENDED, Employee.Status.ARCHIVED)
                else PasswordSecurityEvent.Kind.ACCOUNT_REACTIVATED
            )
            PasswordSecurityEvent.objects.create(
                employee=obj,
                kind=kind,
                changed_by=PasswordSecurityEvent.ChangedBy.ADMINISTRATOR,
                actor=request.user,
                ip_address=request.META.get("REMOTE_ADDR") or None,
            )

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(PasswordSecurityEvent)
class PasswordSecurityEventAdmin(admin.ModelAdmin):
    list_display = ("employee", "kind", "changed_by", "actor", "created_at")
    list_filter = ("kind", "changed_by", "created_at")
    search_fields = ("employee__employee_id", "employee__name", "actor__username")
    readonly_fields = (
        "employee",
        "kind",
        "changed_by",
        "actor",
        "ip_address",
        "created_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(LeadImport)
class LeadImportAdmin(admin.ModelAdmin):
    list_display = (
        "filename",
        "uploaded_by",
        "imported_at",
        "created_count",
        "duplicate_count",
        "invalid_count",
    )
    list_filter = ("imported_at",)
    search_fields = ("filename", "uploaded_by__username")
    readonly_fields = (
        "uploaded_by",
        "filename",
        "created_count",
        "duplicate_count",
        "invalid_count",
        "imported_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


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


@admin.register(TicketReply)
class TicketReplyAdmin(AuditedModelAdmin):
    list_display = ("ticket", "author", "is_internal", "created_at")
    list_filter = ("is_internal", "created_at")
    search_fields = ("ticket__reference", "message", "author__username")
    readonly_fields = ("created_at",)
