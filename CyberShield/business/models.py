import uuid
from decimal import Decimal
from zipfile import BadZipFile, ZipFile

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.files.storage import FileSystemStorage
from django.core.files.storage import Storage
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models, transaction
from django.utils import timezone
from django.utils.deconstruct import deconstructible
from PIL import Image


@deconstructible
class PrivateFileStorage(FileSystemStorage):
    def __init__(self):
        super().__init__(location=settings.PRIVATE_FILE_ROOT, base_url=None)


private_storage = PrivateFileStorage()


@deconstructible
class PrivateAssignmentStorage(Storage):
    def __init__(self):
        if settings.DEBUG or getattr(
            settings,
            "CYBERSHIELD_PERSISTENT_STORAGE_CONFIGURED",
            False,
        ):
            self.backend = private_storage
        elif getattr(settings, "AWS_S3_STORAGE_CONFIGURED", False):
            from storages.backends.s3 import S3Storage

            self.backend = S3Storage()
        else:
            self.backend = private_storage

    def _open(self, name, mode="rb"):
        return self.backend.open(name, mode)

    def _save(self, name, content):
        return self.backend.save(name, content)

    def delete(self, name):
        return self.backend.delete(name)

    def exists(self, name):
        return self.backend.exists(name)

    def size(self, name):
        return self.backend.size(name)

    def path(self, name):
        return self.backend.path(name)

    def get_accessed_time(self, name):
        return self.backend.get_accessed_time(name)

    def get_created_time(self, name):
        return self.backend.get_created_time(name)

    def get_modified_time(self, name):
        return self.backend.get_modified_time(name)


assignment_storage = PrivateAssignmentStorage()


class ProfilePhotoStorage(FileSystemStorage):
    def __new__(cls):
        cloudinary_url = (
            getattr(settings, "CLOUDINARY_URL", "")
            or getattr(settings, "CLOUDINARY_CLOUD_NAME", "")
        )
        aws_bucket = getattr(settings, "AWS_STORAGE_BUCKET_NAME", "")
        if cloudinary_url:
            try:
                from cloudinary_storage.storage import MediaCloudinaryStorage

                return MediaCloudinaryStorage()
            except ImportError:
                pass
        if aws_bucket and getattr(settings, "AWS_S3_STORAGE_CONFIGURED", False):
            try:
                from storages.backends.s3 import S3Storage

                return S3Storage()
            except ImportError:
                pass
        return private_storage


profile_photo_storage = ProfilePhotoStorage()


def private_pdf_path(instance, filename):
    return f"{timezone.now():%Y/%m}/{uuid.uuid4().hex}.pdf"


def project_document_path(instance, filename):
    status = instance.project.status
    project_id = instance.project_id
    return f"projects/{status}/{project_id}/{uuid.uuid4().hex}.pdf"


def profile_picture_path(instance, filename):
    return f"profiles/{timezone.now():%Y/%m}/{uuid.uuid4().hex}.upload"


def assignment_document_path(instance, filename):
    suffix = filename.rsplit(".", 1)[-1].lower()
    return f"calling-assignments/{instance.assignment_id}/{uuid.uuid4().hex}.{suffix}"


def validate_assignment_document(upload):
    max_bytes = int(getattr(settings, "CALLING_ASSIGNMENT_MAX_FILE_BYTES", 20 * 1024 * 1024))
    if upload.size > max_bytes:
        maximum_mb = (max_bytes + 1024 * 1024 - 1) // (1024 * 1024)
        raise ValidationError(f"Assignment files must be {maximum_mb} MB or smaller.")
    position = upload.tell()
    signature = upload.read(8)
    upload.seek(position)
    extension = upload.name.rsplit(".", 1)[-1].lower()
    if extension == "pdf" and signature.startswith(b"%PDF-"):
        return
    if extension == "csv":
        try:
            upload.read().decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise ValidationError("CSV assignment files must use UTF-8 encoding.") from error
        finally:
            upload.seek(position)
        return
    if extension == "xlsx":
        try:
            with ZipFile(upload) as archive:
                names = set(archive.namelist())
                if "[Content_Types].xml" in names and any(
                    name.startswith("xl/worksheets/") for name in names
                ):
                    return
        except (BadZipFile, OSError):
            pass
        finally:
            upload.seek(position)
    raise ValidationError("Upload a valid PDF, .xlsx workbook, or UTF-8 CSV file.")


def validate_private_pdf(upload):
    max_bytes = 25 * 1024 * 1024
    if upload.size > max_bytes:
        raise ValidationError("PDF files must be 25 MB or smaller.")
    position = upload.tell()
    header = upload.read(5)
    upload.seek(position)
    if header != b"%PDF-":
        raise ValidationError("Upload a valid PDF document.")


def validate_profile_image(upload):
    max_bytes = 5 * 1024 * 1024
    if upload.size > max_bytes:
        raise ValidationError("Profile images must be 5 MB or smaller.")
    position = upload.tell()
    try:
        with Image.open(upload) as image:
            image.verify()
        upload.seek(position)
        with Image.open(upload) as image:
            if image.format not in ("JPEG", "PNG", "WEBP"):
                raise ValidationError("Upload a JPEG, PNG, or WebP image.")
    except ValidationError:
        raise
    except Exception:
        upload.seek(position)
        raise ValidationError("Upload a valid JPEG, PNG, or WebP image.")
    finally:
        upload.seek(position)


class Employee(models.Model):
    class Role(models.TextChoices):
        MANAGEMENT = "management", "Management"
        DEVELOPMENT = "development", "Development"
        SECURITY = "security", "Cybersecurity"
        FINANCE = "finance", "Finance"
        SUPPORT = "support", "Support"
        HR = "hr", "Human resources"
        CALLING_EXECUTIVE = "calling_executive", "Calling executive"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"
        ON_LEAVE = "on_leave", "On leave"
        SUSPENDED = "suspended", "Suspended"
        ARCHIVED = "archived", "Archived"

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="employee_record",
    )
    employee_id = models.CharField(max_length=30, unique=True, null=True, blank=True)
    name = models.CharField(max_length=160, blank=True)
    email = models.EmailField(unique=True, null=True, blank=True)
    phone = models.CharField(max_length=32, blank=True)
    alternate_phone = models.CharField(max_length=32, blank=True)
    date_of_birth = models.DateField(null=True, blank=True)
    address = models.TextField(blank=True)
    city = models.CharField(max_length=120, blank=True)
    state = models.CharField(max_length=120, blank=True)
    postal_code = models.CharField(max_length=12, blank=True)
    emergency_contact = models.CharField(max_length=32, blank=True)
    department = models.CharField(max_length=100, blank=True)
    designation = models.CharField(max_length=100, blank=True)
    role = models.CharField(max_length=20, choices=Role.choices)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.ACTIVE)
    calling_target = models.PositiveIntegerField(default=0)
    commission_rate = models.DecimalField(
        max_digits=5,
        decimal_places=2,
        default=Decimal("0.00"),
        validators=[MinValueValidator(Decimal("0.00")), MaxValueValidator(Decimal("100.00"))],
    )
    profile_picture = models.FileField(
        storage=profile_photo_storage,
        upload_to=profile_picture_path,
        validators=[validate_profile_image],
        blank=True,
    )
    confidential_notes = models.TextField(blank=True)
    joined_at = models.DateField(null=True, blank=True)
    profile_completed = models.BooleanField(default=False)
    must_change_password = models.BooleanField(default=False)
    password_reset_required = models.BooleanField(default=False)
    temporary_password_expires_at = models.DateTimeField(null=True, blank=True)
    last_password_change_at = models.DateTimeField(null=True, blank=True)
    last_password_reset_at = models.DateTimeField(null=True, blank=True)
    first_password_changed_at = models.DateTimeField(null=True, blank=True)
    password_change_count = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.get_role_display()})"


class Client(models.Model):
    class Status(models.TextChoices):
        PROSPECT = "prospect", "Prospect"
        ACTIVE = "active", "Active"
        INACTIVE = "inactive", "Inactive"
        ARCHIVED = "archived", "Archived"

    class Source(models.TextChoices):
        ADMIN = "admin", "Administrator"
        ENQUIRY = "enquiry", "Website enquiry"
        CALLING_EXECUTIVE = "calling_executive", "Calling executive"
        IMPORT = "import", "Import"

    class ApprovalStatus(models.TextChoices):
        NOT_REQUIRED = "not_required", "Not required"
        PENDING = "pending", "Pending review"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    client_id = models.CharField(max_length=30, unique=True, blank=True)
    created_by_employee = models.ForeignKey(
        Employee,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_clients",
    )
    source = models.CharField(
        max_length=24,
        choices=Source.choices,
        default=Source.ADMIN,
    )
    approval_status = models.CharField(
        max_length=16,
        choices=ApprovalStatus.choices,
        default=ApprovalStatus.NOT_REQUIRED,
    )
    name = models.CharField(max_length=160)
    company = models.CharField(max_length=160, blank=True)
    email = models.EmailField(blank=True)
    phone = models.CharField(max_length=32, blank=True)
    address = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PROSPECT)
    status_before_archive = models.CharField(
        max_length=16,
        choices=Status.choices,
        blank=True,
    )
    requirements = models.TextField(blank=True)
    history = models.TextField(blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "company"]

    def save(self, *args, **kwargs):
        if self.client_id:
            super().save(*args, **kwargs)
            return

        with transaction.atomic():
            super().save(*args, **kwargs)
            base_id = f"CS-C-{self.pk:05d}"
            client_id = base_id
            suffix = 1
            clients = type(self).objects.using(self._state.db).exclude(pk=self.pk)
            while clients.filter(client_id=client_id).exists():
                client_id = f"{base_id}-{suffix}"
                suffix += 1
            self.client_id = client_id
            type(self).objects.using(self._state.db).filter(pk=self.pk).update(
                client_id=client_id
            )

    def __str__(self):
        return self.company or self.name

    def sync_calling_records(self):
        for request in self.calling_requests.select_related("lead"):
            request.client_name = self.name
            request.business_name = self.company
            request.contact_number = self.phone
            request.email = self.email
            request.location = self.address
            request.save(
                update_fields=[
                    "client_name",
                    "business_name",
                    "contact_number",
                    "email",
                    "location",
                    "updated_at",
                ]
            )
            request.lead.client_name = self.name
            request.lead.business_name = self.company
            request.lead.phone = self.phone
            request.lead.email = self.email
            request.lead.location = self.address
            request.lead.save(
                update_fields=[
                    "client_name",
                    "business_name",
                    "phone",
                    "email",
                    "location",
                    "updated_at",
                ]
            )
        for enquiry in Enquiry.objects.filter(client=self):
            enquiry.full_name = self.name[:80]
            enquiry.email = self.email
            enquiry.phone = self.phone[:20]
            enquiry.company = self.company[:120]
            enquiry.save(
                update_fields=[
                    "full_name",
                    "email",
                    "phone",
                    "company",
                    "updated_at",
                ]
            )


class ClientFeedback(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    idempotency_key = models.UUIDField(unique=True, null=True, blank=True)
    client_name = models.CharField(max_length=80)
    email = models.EmailField(max_length=120)
    company = models.CharField(max_length=120, blank=True)
    service = models.CharField(max_length=120)
    project_reference = models.CharField(max_length=80, blank=True)
    rating = models.PositiveSmallIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(5)]
    )
    feedback = models.TextField(max_length=1500)
    consent = models.BooleanField(default=False)
    verified = models.BooleanField(default=False)
    status = models.CharField(
        max_length=12,
        choices=Status.choices,
        default=Status.PENDING,
    )
    admin_notes = models.TextField(blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="reviewed_client_feedback",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def clean(self):
        if self.status == self.Status.APPROVED and (not self.consent or not self.verified):
            raise ValidationError(
                "Approved feedback requires explicit consent and admin verification."
            )

    def __str__(self):
        return f"{self.client_name} · {self.rating}/5"


class Enquiry(models.Model):
    class RequestType(models.TextChoices):
        GENERAL = "general", "General enquiry"
        CONSULTATION = "consultation", "Consultation"
        SECURITY_AUDIT = "audit", "Security audit"
        CALLBACK = "callback", "Callback"
        SUPPORT = "support", "Support ticket"
        CAREERS = "careers", "Careers"
        OTHER = "other", "Other"

    class Status(models.TextChoices):
        NEW = "new", "New"
        ACCEPTED = "accepted", "Accepted"
        REJECTED = "rejected", "Rejected"
        ASSIGNED = "assigned", "Assigned"
        IN_PROGRESS = "in_progress", "In progress"
        WAITING = "waiting", "Waiting for customer"
        CLOSED = "closed", "Closed"
        ARCHIVED = "archived", "Archived"

    class Priority(models.TextChoices):
        LOW = "low", "Low"
        NORMAL = "normal", "Normal"
        HIGH = "high", "High"
        URGENT = "urgent", "Urgent"

    reference = models.CharField(max_length=16, unique=True, editable=False)
    idempotency_key = models.UUIDField(unique=True, null=True, blank=True)
    request_type = models.CharField(
        max_length=16, choices=RequestType.choices, default=RequestType.GENERAL
    )
    full_name = models.CharField(max_length=80)
    email = models.EmailField(max_length=120)
    phone = models.CharField(max_length=20)
    company = models.CharField(max_length=120, blank=True)
    service = models.CharField(max_length=120)
    budget = models.CharField(max_length=40, blank=True)
    subject = models.CharField(max_length=160)
    message = models.TextField(max_length=1500)
    target_website = models.URLField(max_length=180, blank=True)
    authorized = models.BooleanField(default=False)
    privacy_consent = models.BooleanField(default=False)
    preferred_time = models.DateTimeField(null=True, blank=True)
    priority = models.CharField(
        max_length=12,
        choices=Priority.choices,
        default=Priority.NORMAL,
    )
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.NEW)
    client = models.ForeignKey(Client, null=True, blank=True, on_delete=models.SET_NULL)
    assigned_to = models.ForeignKey(
        Employee, null=True, blank=True, on_delete=models.SET_NULL, related_name="enquiries"
    )
    admin_response = models.TextField(blank=True)
    responded_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if not self.reference:
            self.reference = f"CS-{uuid.uuid4().hex[:10].upper()}"
        super().save(*args, **kwargs)

    def clean(self):
        if self.request_type == self.RequestType.SECURITY_AUDIT:
            if not self.target_website:
                raise ValidationError({"target_website": "A target website is required for audits."})
            if not self.authorized:
                raise ValidationError({"authorized": "Owner authorization is required for audit requests."})

    def __str__(self):
        return self.reference


class MeetingRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending confirmation"
        CONFIRMED = "confirmed", "Confirmed"
        DECLINED = "declined", "Declined"
        COMPLETED = "completed", "Completed"
        CANCELLED = "cancelled", "Cancelled"

    enquiry = models.OneToOneField(Enquiry, on_delete=models.CASCADE, related_name="meeting")
    preferred_at = models.DateTimeField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    admin_notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["preferred_at"]

    def __str__(self):
        return f"{self.enquiry.reference} · {self.get_status_display()}"


class CallbackRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        COMPLETED = "completed", "Completed"
        CANCELLED = "cancelled", "Cancelled"

    enquiry = models.OneToOneField(Enquiry, on_delete=models.CASCADE, related_name="callback")
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PENDING)
    requested_at = models.DateTimeField(auto_now_add=True)
    scheduled_at = models.DateTimeField(null=True, blank=True)
    admin_notes = models.TextField(blank=True)

    def __str__(self):
        return f"{self.enquiry.reference} · {self.get_status_display()}"


class Project(models.Model):
    class Status(models.TextChoices):
        PLANNED = "planned", "Planned"
        PENDING = "pending", "Pending"
        ACTIVE = "active", "Active"
        IN_PROGRESS = "in_progress", "In progress"
        DEMO_READY = "demo_ready", "Demo Ready"
        UNDER_REVIEW = "under_review", "Under review"
        ON_HOLD = "on_hold", "On hold"
        COMPLETED = "completed", "Completed"
        CANCELLED = "cancelled", "Cancelled"

    class ServiceCategory(models.TextChoices):
        CYBER_SECURITY = "cyber_security", "Cyber security"
        WEBSITE_DEVELOPMENT = "website_development", "Website development"
        UI_UX = "ui_ux", "UI/UX design"
        HOSTING = "hosting", "Hosting and maintenance"
        DIGITAL_MARKETING = "digital_marketing", "Digital marketing"

    class PaymentStatus(models.TextChoices):
        UNPAID = "unpaid", "Unpaid"
        PARTIAL = "partial", "Partially paid"
        PAID = "paid", "Paid"
        REFUNDED = "refunded", "Refunded"

    class Priority(models.TextChoices):
        LOW = "low", "Low"
        NORMAL = "normal", "Normal"
        HIGH = "high", "High"
        URGENT = "urgent", "Urgent"

    client = models.ForeignKey(Client, on_delete=models.PROTECT, related_name="projects")
    source_enquiry = models.OneToOneField(
        Enquiry,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="project",
    )
    project_code = models.CharField(max_length=30, unique=True, blank=True)
    name = models.CharField(max_length=180)
    requirements = models.TextField(blank=True)
    service_category = models.CharField(
        max_length=24,
        choices=ServiceCategory.choices,
        default=ServiceCategory.WEBSITE_DEVELOPMENT,
    )
    budget = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        null=True,
        blank=True,
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    advance_payment = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal("0.00"),
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    pending_payment = models.DecimalField(
        max_digits=12,
        decimal_places=2,
        default=Decimal("0.00"),
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    commercial_status = models.CharField(max_length=120, blank=True)
    github_url = models.URLField(max_length=500, blank=True)
    demo_url = models.URLField(max_length=500, blank=True)
    production_url = models.URLField(max_length=500, blank=True)
    payment_status = models.CharField(
        max_length=12,
        choices=PaymentStatus.choices,
        default=PaymentStatus.UNPAID,
    )
    priority = models.CharField(
        max_length=12,
        choices=Priority.choices,
        default=Priority.NORMAL,
    )
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.PLANNED)
    progress = models.PositiveSmallIntegerField(
        default=0, validators=[MinValueValidator(0), MaxValueValidator(100)]
    )
    start_date = models.DateField(null=True, blank=True)
    deadline = models.DateField(null=True, blank=True)
    employees = models.ManyToManyField(Employee, blank=True, related_name="projects")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["deadline", "name"]

    def save(self, *args, **kwargs):
        previous_status = None
        update_fields = kwargs.get("update_fields")
        if self.pk:
            previous_status = (
                type(self).objects.filter(pk=self.pk)
                .values_list("status", flat=True)
                .first()
            )

        if self.project_code:
            super().save(*args, **kwargs)
        else:
            with transaction.atomic():
                super().save(*args, **kwargs)
                base_code = f"CS-{self.created_at:%Y}-{self.pk:03d}"
                project_code = base_code
                suffix = 1
                projects = type(self).objects.using(self._state.db).exclude(
                    pk=self.pk
                )
                while projects.filter(project_code=project_code).exists():
                    project_code = f"{base_code}-{suffix}"
                    suffix += 1
                self.project_code = project_code
                type(self).objects.using(self._state.db).filter(pk=self.pk).update(
                    project_code=project_code
                )

        if (
            previous_status
            and previous_status != self.status
            and (update_fields is None or "status" in update_fields)
        ):
            for document in self.documents.all():
                document.move_to_status_folder()
            calling_request = InterestedClientRequest.objects.filter(
                project_id=self.pk
            ).select_related("executive").first()
            if calling_request:
                ExecutiveNotification.objects.create(
                    employee=calling_request.executive,
                    title="Project status updated",
                    message=f"{self.name} is now {self.get_status_display()}.",
                )

    def __str__(self):
        return self.name


class EmployeeTask(models.Model):
    class Status(models.TextChoices):
        TODO = "todo", "To do"
        IN_PROGRESS = "in_progress", "In progress"
        BLOCKED = "blocked", "Blocked"
        DONE = "done", "Done"

    project = models.ForeignKey(
        Project, null=True, blank=True, on_delete=models.SET_NULL, related_name="tasks"
    )
    assigned_to = models.ForeignKey(
        Employee, null=True, blank=True, on_delete=models.SET_NULL, related_name="tasks"
    )
    title = models.CharField(max_length=180)
    description = models.TextField(blank=True)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.TODO)
    due_at = models.DateField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["due_at", "title"]

    def __str__(self):
        return self.title


class ProjectDocument(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name="documents")
    title = models.CharField(max_length=160)
    file = models.FileField(
        storage=private_storage,
        upload_to=project_document_path,
        validators=[validate_private_pdf],
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )

    def __str__(self):
        return f"{self.project}: {self.title}"

    def move_to_status_folder(self):
        old_name = self.file.name
        if not old_name:
            return
        new_name = project_document_path(self, old_name.rsplit("/", 1)[-1])
        if old_name == new_name:
            return
        with self.file.open("rb") as source:
            saved_name = self.file.storage.save(new_name, source)
        self.file.name = saved_name
        self.save(update_fields=["file"])
        self.file.storage.delete(old_name)


class Invoice(models.Model):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        SENT = "sent", "Sent"
        OVERDUE = "overdue", "Overdue"
        PAID = "paid", "Paid"
        VOID = "void", "Void"

    number = models.CharField(max_length=40, unique=True)
    client = models.ForeignKey(Client, on_delete=models.PROTECT, related_name="invoices")
    project = models.ForeignKey(
        Project, null=True, blank=True, on_delete=models.SET_NULL, related_name="invoices"
    )
    total_amount = models.DecimalField(
        max_digits=12, decimal_places=2, validators=[MinValueValidator("0.01")]
    )
    currency = models.CharField(max_length=3, choices=[("INR", "INR")], default="INR")
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.DRAFT)
    issued_at = models.DateField(null=True, blank=True)
    due_at = models.DateField(null=True, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.number

    @property
    def amount_paid(self):
        return sum((payment.amount for payment in self.payments.all()), start=0)

    @property
    def balance_due(self):
        return self.total_amount - self.amount_paid


class Payment(models.Model):
    invoice = models.ForeignKey(Invoice, on_delete=models.PROTECT, related_name="payments")
    amount = models.DecimalField(
        max_digits=12, decimal_places=2, validators=[MinValueValidator("0.01")]
    )
    received_at = models.DateField(default=timezone.localdate)
    reference = models.CharField(max_length=120, blank=True)
    method = models.CharField(max_length=40, blank=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    verified = models.BooleanField(default=False)
    verified_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="verified_client_payments",
    )
    verified_at = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ["-received_at", "-pk"]

    def __str__(self):
        return f"{self.invoice.number} · {self.amount} {self.invoice.currency}"


class Expense(models.Model):
    project = models.ForeignKey(
        Project, null=True, blank=True, on_delete=models.SET_NULL, related_name="expenses"
    )
    description = models.CharField(max_length=180)
    amount = models.DecimalField(
        max_digits=12, decimal_places=2, validators=[MinValueValidator("0.01")]
    )
    incurred_at = models.DateField(default=timezone.localdate)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    notes = models.TextField(blank=True)

    class Meta:
        ordering = ["-incurred_at"]

    def __str__(self):
        return f"{self.description} · {self.amount}"


class SecurityReport(models.Model):
    class Severity(models.TextChoices):
        CRITICAL = "critical", "Critical"
        HIGH = "high", "High"
        MEDIUM = "medium", "Medium"
        LOW = "low", "Low"
        INFORMATIONAL = "informational", "Informational"

    class RemediationStatus(models.TextChoices):
        OPEN = "open", "Open"
        IN_PROGRESS = "in_progress", "In progress"
        REMEDIATED = "remediated", "Remediated"
        ACCEPTED = "accepted", "Risk accepted"

    client = models.ForeignKey(Client, on_delete=models.PROTECT, related_name="security_reports")
    project = models.ForeignKey(
        Project, null=True, blank=True, on_delete=models.SET_NULL, related_name="security_reports"
    )
    title = models.CharField(max_length=180)
    report_type = models.CharField(max_length=80)
    severity = models.CharField(max_length=16, choices=Severity.choices)
    remediation_status = models.CharField(
        max_length=16, choices=RemediationStatus.choices, default=RemediationStatus.OPEN
    )
    file = models.FileField(
        storage=private_storage,
        upload_to=private_pdf_path,
        validators=[validate_private_pdf],
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )

    class Meta:
        ordering = ["-uploaded_at"]

    def __str__(self):
        return f"{self.title} · {self.client}"


class InternshipApplication(models.Model):
    class Status(models.TextChoices):
        NEW = "new", "New"
        REVIEWING = "reviewing", "Reviewing"
        SHORTLISTED = "shortlisted", "Shortlisted"
        INTERVIEW = "interview", "Interview scheduled"
        ACCEPTED = "accepted", "Accepted"
        REJECTED = "rejected", "Rejected"

    name = models.CharField(max_length=160)
    email = models.EmailField()
    phone = models.CharField(max_length=32, blank=True)
    position = models.CharField(max_length=160)
    resume = models.FileField(
        storage=private_storage,
        upload_to=private_pdf_path,
        validators=[validate_private_pdf],
    )
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.NEW)
    interview_at = models.DateTimeField(null=True, blank=True)
    notes = models.TextField(blank=True)
    applied_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-applied_at"]

    def __str__(self):
        return f"{self.name} · {self.position}"


class SupportTicket(models.Model):
    class Priority(models.TextChoices):
        LOW = "low", "Low"
        NORMAL = "normal", "Normal"
        HIGH = "high", "High"
        URGENT = "urgent", "Urgent"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        IN_PROGRESS = "in_progress", "In progress"
        WAITING = "waiting", "Waiting"
        RESOLVED = "resolved", "Resolved"
        CLOSED = "closed", "Closed"

    reference = models.CharField(max_length=16, unique=True, editable=False)
    client = models.ForeignKey(Client, null=True, blank=True, on_delete=models.SET_NULL)
    enquiry = models.ForeignKey(
        Enquiry, null=True, blank=True, on_delete=models.SET_NULL, related_name="tickets"
    )
    subject = models.CharField(max_length=180)
    message = models.TextField(max_length=5000)
    priority = models.CharField(max_length=12, choices=Priority.choices, default=Priority.NORMAL)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.OPEN)
    assigned_to = models.ForeignKey(
        Employee, null=True, blank=True, on_delete=models.SET_NULL, related_name="tickets"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        if not self.reference:
            self.reference = f"TK-{uuid.uuid4().hex[:10].upper()}"
        super().save(*args, **kwargs)

    def __str__(self):
        return self.reference


class TicketReply(models.Model):
    ticket = models.ForeignKey(SupportTicket, on_delete=models.CASCADE, related_name="replies")
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    message = models.TextField(max_length=5000)
    is_internal = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return f"Reply to {self.ticket.reference}"


class AdminActivity(models.Model):
    user = models.CharField(max_length=150)
    action = models.CharField(max_length=40)
    object_type = models.CharField(max_length=120, blank=True)
    object_id = models.CharField(max_length=80, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name_plural = "admin activity"

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} · {self.user} · {self.action}"


class PasswordSecurityEvent(models.Model):
    class Kind(models.TextChoices):
        TEMPORARY_CREDENTIAL_CREATED = "temporary_created", "Temporary credential created"
        PASSWORD_CHANGED = "password_changed", "Password changed"
        PASSWORD_RESET = "password_reset", "Password reset"
        FORCED_CHANGE = "forced_change", "Password change required"
        FIRST_LOGIN = "first_login", "First login"
        ACCOUNT_SUSPENDED = "account_suspended", "Account suspended"
        ACCOUNT_REACTIVATED = "account_reactivated", "Account reactivated"
        ACCOUNT_ARCHIVED = "account_archived", "Account archived"
        ACCOUNT_SECURITY = "account_security", "Account security action"

    class ChangedBy(models.TextChoices):
        EMPLOYEE = "employee", "Employee"
        ADMINISTRATOR = "administrator", "Administrator"
        SYSTEM = "system", "System"

    employee = models.ForeignKey(
        Employee, on_delete=models.CASCADE, related_name="password_security_events"
    )
    kind = models.CharField(max_length=32, choices=Kind.choices)
    changed_by = models.CharField(max_length=16, choices=ChangedBy.choices)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="calling_password_events",
    )
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        indexes = [models.Index(fields=["employee", "created_at"])]

    def __str__(self):
        return f"{self.employee.employee_id} · {self.get_kind_display()}"


class PublicSubmissionThrottle(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    submissions = models.PositiveSmallIntegerField(default=0)
    window_started_at = models.DateTimeField()
    blocked_until = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "Public submission throttle"
        verbose_name_plural = "Public submission throttles"


class Lead(models.Model):
    class Status(models.TextChoices):
        NEW = "new", "New"
        NOT_CALLED = "not_called", "Not called"
        CONTACTED = "contacted", "Contacted"
        INTERESTED = "interested", "Interested"
        NOT_INTERESTED = "not_interested", "Not interested"
        FOLLOW_UP = "follow_up", "Follow-up required"
        NO_ANSWER = "no_answer", "No answer"
        BUSY = "busy", "Busy"
        CALL_BACK_LATER = "call_back_later", "Call back later"
        NOT_REACHABLE = "not_reachable", "Not reachable"
        INVALID_NUMBER = "invalid_number", "Invalid number"
        WRONG_NUMBER = "wrong_number", "Wrong number"
        PROPOSAL = "proposal", "Proposal requested"
        CONVERTED = "converted", "Converted"
        DO_NOT_CALL = "do_not_call", "Do not call"

    lead_id = models.CharField(max_length=40, unique=True, blank=True)
    source_lead_id = models.CharField(max_length=40, blank=True)
    client_name = models.CharField(max_length=160)
    business_name = models.CharField(max_length=160, blank=True)
    contact_person = models.CharField(max_length=160, blank=True)
    phone = models.CharField(
        max_length=32,
        validators=[
            RegexValidator(regex=r"^(?=(?:[^\d]*\d){7,20}[^\d]*$)[0-9+() .-]{7,32}$")
        ],
    )
    email = models.EmailField(blank=True)
    location = models.CharField(max_length=180, blank=True)
    address = models.TextField(blank=True)
    category = models.CharField(max_length=120, blank=True)
    website_url = models.URLField(max_length=500, blank=True)
    notes = models.TextField(blank=True)
    outreach_authorized = models.BooleanField(default=False)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.NEW)
    next_follow_up = models.DateTimeField(null=True, blank=True)
    assigned_employee = models.ForeignKey(
        Employee,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="calling_leads",
    )
    assignment = models.ForeignKey(
        "LeadAssignmentBatch",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="leads",
    )
    assigned_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_calling_leads",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at", "-pk"]
        indexes = [
            models.Index(fields=["assigned_employee", "status"]),
            models.Index(fields=["phone"]),
        ]

    def save(self, *args, **kwargs):
        if not self.lead_id:
            super().save(*args, **kwargs)
            self.lead_id = f"CS-L-{self.pk:06d}"
            type(self).objects.filter(pk=self.pk).update(lead_id=self.lead_id)
            return
        super().save(*args, **kwargs)

    @property
    def telephone_uri(self):
        digits = "".join(character for character in self.phone if character.isdigit())
        return f"+{digits}" if self.phone.strip().startswith("+") else digits

    def __str__(self):
        return f"{self.lead_id or 'New lead'} · {self.client_name}"


class LeadImport(models.Model):
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="calling_lead_imports",
    )
    filename = models.CharField(max_length=255)
    created_count = models.PositiveIntegerField(default=0)
    duplicate_count = models.PositiveIntegerField(default=0)
    invalid_count = models.PositiveIntegerField(default=0)
    imported_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-imported_at", "-pk"]

    def __str__(self):
        return f"{self.filename} · {self.imported_at:%Y-%m-%d %H:%M}"


class LeadAssignment(models.Model):
    lead = models.ForeignKey(Lead, on_delete=models.CASCADE, related_name="assignment_history")
    employee = models.ForeignKey(
        Employee, on_delete=models.PROTECT, related_name="lead_assignments"
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
    )
    assigned_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-assigned_at", "-pk"]

    def __str__(self):
        return f"{self.lead.lead_id} → {self.employee.name}"


class LeadAssignmentBatch(models.Model):
    class Priority(models.TextChoices):
        LOW = "low", "Low"
        NORMAL = "normal", "Normal"
        HIGH = "high", "High"
        URGENT = "urgent", "Urgent"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        COMPLETED = "completed", "Completed"
        REVOKED = "revoked", "Revoked"
        ARCHIVED = "archived", "Archived"

    employee = models.ForeignKey(
        Employee, on_delete=models.PROTECT, related_name="lead_batches"
    )
    title = models.CharField(max_length=180)
    priority = models.CharField(
        max_length=12, choices=Priority.choices, default=Priority.NORMAL
    )
    deadline = models.DateTimeField(null=True, blank=True)
    instructions = models.TextField(blank=True, max_length=3000)
    notes = models.TextField(blank=True, max_length=3000)
    status = models.CharField(
        max_length=12, choices=Status.choices, default=Status.ACTIVE
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_calling_assignments",
    )
    assigned_at = models.DateTimeField(default=timezone.now)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-assigned_at", "-pk"]

    @property
    def imported_lead_count(self):
        return self.leads.filter(assigned_employee=self.employee).count()

    @property
    def completed_lead_count(self):
        return self.leads.filter(assigned_employee=self.employee).filter(
            status__in=(
                Lead.Status.CONTACTED,
                Lead.Status.INTERESTED,
                Lead.Status.NOT_INTERESTED,
                Lead.Status.NO_ANSWER,
                Lead.Status.BUSY,
                Lead.Status.NOT_REACHABLE,
                Lead.Status.INVALID_NUMBER,
                Lead.Status.WRONG_NUMBER,
                Lead.Status.PROPOSAL,
                Lead.Status.CONVERTED,
                Lead.Status.DO_NOT_CALL,
            )
        ).count()

    @property
    def pending_lead_count(self):
        return self.leads.filter(
            assigned_employee=self.employee,
            status__in=(
                Lead.Status.NEW,
                Lead.Status.NOT_CALLED,
                Lead.Status.FOLLOW_UP,
                Lead.Status.CALL_BACK_LATER,
            ),
        ).count()

    @property
    def recorded_call_count(self):
        return LeadCall.objects.filter(
            lead__assignment=self,
            employee=self.employee,
        ).count()

    @property
    def interested_count(self):
        return self.leads.filter(
            assigned_employee=self.employee,
            status=Lead.Status.INTERESTED,
        ).count()

    @property
    def follow_up_count(self):
        return self.leads.filter(
            assigned_employee=self.employee,
            status__in=(Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER),
        ).count()

    @property
    def progress_percent(self):
        total = self.imported_lead_count
        return round(self.completed_lead_count * 100 / total) if total else 0

    def __str__(self):
        return f"{self.title} · {self.employee.employee_id}"


class LeadAssignmentDocument(models.Model):
    assignment = models.ForeignKey(
        LeadAssignmentBatch, on_delete=models.CASCADE, related_name="documents"
    )
    file = models.FileField(
        storage=assignment_storage,
        upload_to=assignment_document_path,
        validators=[validate_assignment_document],
    )
    original_filename = models.CharField(max_length=255)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="uploaded_calling_documents",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "pk"]

    @property
    def extension(self):
        return self.original_filename.rsplit(".", 1)[-1].lower()

    def __str__(self):
        return self.original_filename


class LeadCall(models.Model):
    lead = models.ForeignKey(Lead, on_delete=models.CASCADE, related_name="calls")
    employee = models.ForeignKey(
        Employee, on_delete=models.PROTECT, related_name="lead_calls"
    )
    outcome = models.CharField(max_length=20, choices=Lead.Status.choices)
    client_response = models.TextField(blank=True, max_length=2000)
    notes = models.TextField(blank=True)
    follow_up_reason = models.CharField(max_length=240, blank=True)
    duration_seconds = models.PositiveIntegerField(null=True, blank=True)
    next_follow_up = models.DateTimeField(null=True, blank=True)
    called_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-called_at", "-pk"]
        indexes = [models.Index(fields=["employee", "called_at"])]

    def clean(self):
        if self.duration_seconds is not None and self.duration_seconds > 86400:
            raise ValidationError({"duration_seconds": "Duration must be less than 24 hours."})
        scheduled_outcomes = (Lead.Status.FOLLOW_UP, Lead.Status.CALL_BACK_LATER)
        if self.outcome in scheduled_outcomes and not self.next_follow_up:
            raise ValidationError({"next_follow_up": "A follow-up outcome needs a scheduled date."})
        if self.outcome in scheduled_outcomes and not self.follow_up_reason.strip():
            raise ValidationError({"follow_up_reason": "A follow-up reason is required."})
        if self.outcome not in scheduled_outcomes and self.next_follow_up:
            raise ValidationError({"next_follow_up": "Only follow-up outcomes can be scheduled."})
        if self.next_follow_up and self.next_follow_up <= timezone.now():
            raise ValidationError({"next_follow_up": "Follow-up time must be in the future."})
        if self.outcome == Lead.Status.DO_NOT_CALL and self.next_follow_up:
            raise ValidationError({"next_follow_up": "Do-not-call leads cannot have a follow-up."})

    def __str__(self):
        return f"{self.lead.lead_id} · {self.get_outcome_display()}"


class InterestedClientRequest(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending review"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    class WebsiteType(models.TextChoices):
        NEW = "new", "New website"
        REDESIGN = "redesign", "Redesign"
        ECOMMERCE = "ecommerce", "E-commerce"
        APPLICATION = "application", "Application"
        PORTFOLIO = "portfolio", "Portfolio"
        OTHER = "other", "Other"

    lead = models.ForeignKey(
        Lead, on_delete=models.PROTECT, related_name="interested_requests"
    )
    executive = models.ForeignKey(
        Employee, on_delete=models.PROTECT, related_name="interested_requests"
    )
    assignment = models.ForeignKey(
        "LeadAssignmentBatch",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="interested_requests",
    )
    enquiry = models.OneToOneField(
        Enquiry, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="calling_request",
    )
    client = models.ForeignKey(
        Client, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="calling_requests",
    )
    project = models.OneToOneField(
        Project, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="calling_request",
    )
    client_name = models.CharField(max_length=160)
    business_name = models.CharField(max_length=160, blank=True)
    contact_number = models.CharField(max_length=32)
    email = models.EmailField(blank=True)
    location = models.CharField(max_length=180, blank=True)
    business_category = models.CharField(max_length=120, blank=True)
    service = models.CharField(max_length=120)
    existing_website = models.URLField(max_length=500, blank=True)
    website_type = models.CharField(
        max_length=20, choices=WebsiteType.choices, blank=True
    )
    estimated_budget = models.DecimalField(
        max_digits=12, decimal_places=2, null=True, blank=True,
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    approved_quote = models.DecimalField(
        max_digits=12, decimal_places=2, null=True, blank=True,
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    required_features = models.TextField(blank=True)
    preferred_completion_date = models.DateField(null=True, blank=True)
    delivery_timeline = models.CharField(max_length=120, blank=True)
    project_requirements = models.TextField()
    additional_notes = models.TextField(blank=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PENDING)
    admin_notes = models.TextField(blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="reviewed_calling_requests",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.client_name} · {self.service}"


class CommissionRule(models.Model):
    class Kind(models.TextChoices):
        PERCENTAGE = "percentage", "Percentage"
        FIXED = "fixed", "Fixed amount"

    name = models.CharField(max_length=120, unique=True)
    kind = models.CharField(max_length=12, choices=Kind.choices)
    percentage = models.DecimalField(
        max_digits=5, decimal_places=2, default=Decimal("0.00"),
        validators=[MinValueValidator(Decimal("0.00")), MaxValueValidator(Decimal("100.00"))],
    )
    fixed_amount = models.DecimalField(
        max_digits=12, decimal_places=2, default=Decimal("0.00"),
        validators=[MinValueValidator(Decimal("0.00"))],
    )
    is_active = models.BooleanField(default=True)
    employee = models.ForeignKey(
        Employee,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="commission_rules",
    )
    project = models.ForeignKey(
        Project,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="commission_rules",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def clean(self):
        if self.kind == self.Kind.PERCENTAGE and self.fixed_amount:
            raise ValidationError({"fixed_amount": "Percentage rules cannot set a fixed amount."})
        if self.kind == self.Kind.FIXED and self.percentage:
            raise ValidationError({"percentage": "Fixed rules cannot set a percentage."})

    def __str__(self):
        return self.name


class ExecutiveCommission(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        UNDER_REVIEW = "under_review", "Under review"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"
        PAID = "paid", "Paid"

    executive = models.ForeignKey(
        Employee, on_delete=models.PROTECT, related_name="commissions"
    )
    project = models.ForeignKey(Project, on_delete=models.PROTECT, related_name="executive_commissions")
    payment = models.OneToOneField(
        Payment, on_delete=models.PROTECT, related_name="executive_commission"
    )
    rule = models.ForeignKey(
        CommissionRule, null=True, blank=True, on_delete=models.PROTECT
    )
    eligible_amount = models.DecimalField(max_digits=12, decimal_places=2)
    applied_rate = models.DecimalField(max_digits=12, decimal_places=2)
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PENDING)
    payment_reference = models.CharField(max_length=120, blank=True)
    paid_at = models.DateTimeField(null=True, blank=True)
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="approved_executive_commissions",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.executive.name} · {self.amount}"


class ExecutiveNotification(models.Model):
    employee = models.ForeignKey(
        Employee, on_delete=models.CASCADE, related_name="crm_notifications"
    )
    title = models.CharField(max_length=160)
    message = models.TextField(max_length=1000)
    record_url = models.CharField(max_length=500, blank=True)
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.employee.name} · {self.title}"


class CallingAdminNotification(models.Model):
    class Kind(models.TextChoices):
        FIRST_LOGIN = "first_login", "Employee first login"
        PROFILE_COMPLETED = "profile_completed", "Employee profile completed"
        PASSWORD_CHANGED = "password_changed", "Employee password changed"
        INTERESTED_REQUEST = "interested_request", "Interested client request"
        STAFF_CLIENT_CREATED = "staff_client_created", "Staff client created"
        STAFF_CLIENT_UPDATED = "staff_client_updated", "Staff client updated"
        CLIENT_STATUS_CHANGED = "client_status_changed", "Client status changed"
        PROJECT_REQUEST = "project_request", "Project approval request"
        ACCOUNT_SECURITY = "account_security", "Employee account security"
        ASSIGNMENT_COMPLETED = "assignment_completed", "Lead assignment completed"

    employee = models.ForeignKey(
        Employee,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="admin_notifications",
    )
    kind = models.CharField(max_length=32, choices=Kind.choices)
    title = models.CharField(max_length=160)
    message = models.CharField(max_length=500)
    record_url = models.CharField(max_length=500, blank=True)
    read_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        indexes = [models.Index(fields=["read_at", "created_at"])]

    def __str__(self):
        return self.title


class ServiceEntry(models.Model):
    name = models.CharField(max_length=120, unique=True)
    category = models.CharField(max_length=80)
    description = models.TextField(blank=True)
    is_active = models.BooleanField(default=True)
    display_order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["display_order", "name"]

    def __str__(self):
        return self.name


class PricingEntry(models.Model):
    name = models.CharField(max_length=120)
    service = models.ForeignKey(ServiceEntry, null=True, blank=True, on_delete=models.SET_NULL)
    price = models.DecimalField(
        max_digits=12, decimal_places=2, validators=[MinValueValidator("0.00")]
    )
    billing_period = models.CharField(max_length=40, blank=True)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class BlogPost(models.Model):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        PUBLISHED = "published", "Published"
        ARCHIVED = "archived", "Archived"

    title = models.CharField(max_length=180)
    slug = models.SlugField(max_length=200, unique=True)
    summary = models.TextField(blank=True)
    body = models.TextField()
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.DRAFT)
    published_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]

    def __str__(self):
        return self.title


class PortfolioEntry(models.Model):
    title = models.CharField(max_length=180)
    summary = models.TextField(blank=True)
    public_url = models.URLField(blank=True)
    is_published = models.BooleanField(default=False)
    display_order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["display_order", "title"]

    def __str__(self):
        return self.title


class CaseStudy(models.Model):
    title = models.CharField(max_length=180)
    summary = models.TextField()
    details = models.TextField(blank=True)
    is_published = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.title


class FAQEntry(models.Model):
    question = models.CharField(max_length=240)
    answer = models.TextField()
    is_published = models.BooleanField(default=False)
    display_order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["display_order", "question"]

    def __str__(self):
        return self.question


class LegalPage(models.Model):
    title = models.CharField(max_length=160)
    slug = models.SlugField(max_length=180, unique=True)
    body = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.title


class CompanyProfile(models.Model):
    name = models.CharField(max_length=160, default="Cyber Shield")
    description = models.TextField(blank=True)
    email = models.EmailField(blank=True)
    phone = models.CharField(max_length=32, blank=True)
    address = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name


class SEOEntry(models.Model):
    path = models.CharField(max_length=250, unique=True)
    title = models.CharField(max_length=180, blank=True)
    description = models.CharField(max_length=320, blank=True)
    canonical_url = models.URLField(blank=True)
    robots = models.CharField(max_length=80, blank=True)
    structured_data = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.path
