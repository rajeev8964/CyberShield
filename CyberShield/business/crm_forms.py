from django import forms
from django.conf import settings
from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.utils import timezone

from .models import (
    Client,
    CommissionRule,
    Employee,
    InterestedClientRequest,
    Lead,
    LeadAssignmentBatch,
    LeadCall,
)


PHONE_VALIDATOR = RegexValidator(
    regex=r"^(?=(?:[^\d]*\d){7,20}[^\d]*$)[0-9+() .-]{7,32}$",
    message="Enter a valid telephone number.",
)


class ExecutiveForm(forms.ModelForm):
    class Meta:
        model = Employee
        fields = (
            "name",
            "email",
            "phone",
            "alternate_phone",
            "date_of_birth",
            "address",
            "city",
            "state",
            "postal_code",
            "emergency_contact",
            "profile_picture",
            "joined_at",
            "calling_target",
            "commission_rate",
            "status",
        )
        widgets = {
            "joined_at": forms.DateInput(attrs={"type": "date"}),
            "date_of_birth": forms.DateInput(attrs={"type": "date"}),
            "address": forms.Textarea(attrs={"rows": 3}),
            "postal_code": forms.TextInput(attrs={"maxlength": "6"}),
            "profile_picture": forms.ClearableFileInput(attrs={"accept": "image/png,image/jpeg,image/gif,image/webp"}),
            "commission_rate": forms.NumberInput(attrs={"min": "0", "max": "100", "step": "0.01"}),
        }

    def clean_phone(self):
        phone = self.cleaned_data["phone"].strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

    def clean_email(self):
        email = (self.cleaned_data.get("email") or "").strip().casefold()
        duplicates = Employee.objects.filter(email__iexact=email).exclude(pk=self.instance.pk)
        if email and duplicates.exists():
            raise forms.ValidationError("An employee with this email already exists.")
        User = get_user_model()
        user_accounts = User._default_manager.filter(email__iexact=email) if email else User._default_manager.none()
        if self.instance.user_id:
            user_accounts = user_accounts.exclude(pk=self.instance.user_id)
        if user_accounts.exists():
            raise forms.ValidationError("This email address is already associated with another login.")
        return email

    def clean_profile_picture(self):
        image = self.cleaned_data.get("profile_picture")
        if image and not settings.PROFILE_PHOTO_STORAGE_CONFIGURED:
            raise forms.ValidationError(
                "Profile photo upload is unavailable until persistent private storage is configured."
            )
        return image

class ExecutiveCreateForm(forms.Form):
    status = forms.ChoiceField(
        choices=(
            (Employee.Status.ACTIVE, "Active"),
            (Employee.Status.INACTIVE, "Inactive"),
            (Employee.Status.SUSPENDED, "Suspended"),
        ),
        initial=Employee.Status.ACTIVE,
    )
    temporary_password = forms.CharField(
        required=False,
        max_length=128,
        strip=False,
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password"},
            render_value=False,
        ),
        help_text="Optional. Leave blank to generate a strong random password.",
    )

    def clean_temporary_password(self):
        password = self.cleaned_data.get("temporary_password", "")
        if password:
            password_validation.validate_password(password)
        return password


class ExecutiveProfileForm(forms.ModelForm):
    class Meta:
        model = Employee
        fields = (
            "name",
            "email",
            "phone",
            "alternate_phone",
            "date_of_birth",
            "address",
            "city",
            "state",
            "postal_code",
            "emergency_contact",
            "profile_picture",
        )
        widgets = {
            "date_of_birth": forms.DateInput(attrs={"type": "date"}),
            "address": forms.Textarea(attrs={"rows": 3, "autocomplete": "street-address"}),
            "postal_code": forms.TextInput(attrs={"inputmode": "numeric", "maxlength": "6"}),
            "profile_picture": forms.ClearableFileInput(attrs={"accept": "image/png,image/jpeg,image/gif,image/webp"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field in ("name", "email", "phone", "date_of_birth", "address", "city", "state", "postal_code"):
            self.fields[field].required = True
        self.fields["profile_picture"].required = False
        self.fields["email"].widget.attrs["autocomplete"] = "email"
        self.fields["phone"].widget.attrs["autocomplete"] = "tel"
        self.fields["alternate_phone"].widget.attrs["autocomplete"] = "tel"
        self.fields["emergency_contact"].required = False

    def clean_profile_picture(self):
        image = self.cleaned_data.get("profile_picture")
        if image and not settings.PROFILE_PHOTO_STORAGE_CONFIGURED:
            raise forms.ValidationError(
                "Profile photo upload is unavailable until persistent private storage is configured."
            )
        return image

    def clean_phone(self):
        phone = self.cleaned_data["phone"].strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

    def clean_alternate_phone(self):
        phone = self.cleaned_data.get("alternate_phone", "").strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

    def clean_emergency_contact(self):
        phone = self.cleaned_data.get("emergency_contact", "").strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

    def clean_postal_code(self):
        postal_code = self.cleaned_data["postal_code"].strip()
        if not postal_code.isdigit() or len(postal_code) != 6:
            raise forms.ValidationError("Enter a valid six-digit PIN code.")
        return postal_code

    def clean_email(self):
        email = self.cleaned_data["email"].strip().casefold()
        if Employee.objects.filter(email__iexact=email).exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError("An employee with this email already exists.")
        User = get_user_model()
        user_accounts = User._default_manager.filter(email__iexact=email)
        if self.instance.user_id:
            user_accounts = user_accounts.exclude(pk=self.instance.user_id)
        if user_accounts.exists():
            raise forms.ValidationError("This email address is already associated with another login.")
        return email


class LeadAssignmentForm(forms.Form):
    executive = forms.ModelChoiceField(
        queryset=Employee.objects.none(),
        empty_label="Select a calling executive",
    )
    confirm_outreach_authorized = forms.BooleanField(
        required=True,
        label="I confirm the selected contacts are authorized for outreach",
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["executive"].queryset = Employee.objects.filter(
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
            user__is_active=True,
        ).order_by("name")


class LeadCreateForm(forms.ModelForm):
        outreach_authorized = forms.BooleanField(
            required=True,
            label="I confirm the organization is authorized to contact this person",
        )

        class Meta:
            model = Lead
            fields = (
                "client_name",
                "business_name",
                "contact_person",
                "phone",
                "email",
                "location",
                "category",
                "address",
                "website_url",
                "notes",
                "outreach_authorized",
            )
            widgets = {
                "address": forms.Textarea(attrs={"rows": 2}),
                "notes": forms.Textarea(attrs={"rows": 3}),
            }

        def clean_phone(self):
            phone = self.cleaned_data["phone"].strip()
            PHONE_VALIDATOR(phone)
            return phone


class MultipleFileInput(forms.FileInput):
    allow_multiple_selected = True


class MultipleFileField(forms.FileField):
    widget = MultipleFileInput

    def clean(self, data, initial=None):
        if not data:
            return super().clean(data, initial)
        if isinstance(data, (list, tuple)):
            if not data:
                return super().clean(None, initial)
            return [super(MultipleFileField, self).clean(item, initial) for item in data]
        return [super().clean(data, initial)]


class LeadAssignmentBatchForm(forms.ModelForm):
    employee = forms.ModelChoiceField(
        queryset=Employee.objects.none(),
        label="Employee",
    )
    files = MultipleFileField(
        required=True,
        widget=MultipleFileInput(attrs={"multiple": True, "accept": ".pdf,.xlsx,.csv"}),
        help_text="PDF, Excel (.xlsx), or UTF-8 CSV files; maximum 20 MB each.",
    )

    class Meta:
        model = LeadAssignmentBatch
        fields = (
            "employee",
            "title",
            "priority",
            "deadline",
            "instructions",
            "notes",
        )
        widgets = {
            "deadline": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "instructions": forms.Textarea(attrs={"rows": 3}),
            "notes": forms.Textarea(attrs={"rows": 3}),
        }

    def __init__(self, *args, **kwargs):
        employee = kwargs.pop("employee", None)
        super().__init__(*args, **kwargs)
        maximum_mb = (
            settings.CALLING_ASSIGNMENT_MAX_FILE_BYTES + 1024 * 1024 - 1
        ) // (1024 * 1024)
        self.fields["files"].help_text = (
            f"PDF, Excel (.xlsx), or UTF-8 CSV files; maximum {maximum_mb} MB each."
        )
        self.fields["employee"].queryset = Employee.objects.filter(
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
            user__is_active=True,
        ).order_by("employee_id")
        if employee:
            self.fields["employee"].initial = employee.pk
            self.fields["employee"].disabled = True

    def clean_files(self):
        files = self.files.getlist("files")
        if not files:
            raise forms.ValidationError("Select at least one PDF, Excel, or CSV document.")
        if len(files) > 10:
            raise forms.ValidationError("Upload no more than 10 documents per assignment.")
        if sum(upload.size for upload in files) > settings.CALLING_ASSIGNMENT_MAX_TOTAL_BYTES:
            maximum_mb = settings.CALLING_ASSIGNMENT_MAX_TOTAL_BYTES // (1024 * 1024)
            raise forms.ValidationError(
                f"Combined assignment documents must be {maximum_mb} MB or smaller."
            )
        for upload in files:
            try:
                from .models import validate_assignment_document

                validate_assignment_document(upload)
            except ValidationError as error:
                raise forms.ValidationError(f"{upload.name}: {error.messages[0]}") from error
        return files


class LeadAssignmentEditForm(forms.ModelForm):
    class Meta:
        model = LeadAssignmentBatch
        fields = ("title", "priority", "deadline", "instructions", "notes")
        widgets = {
            "deadline": forms.DateTimeInput(attrs={"type": "datetime-local"}),
            "instructions": forms.Textarea(attrs={"rows": 3}),
            "notes": forms.Textarea(attrs={"rows": 3}),
        }


class AssignmentLeadForm(forms.ModelForm):
    outreach_authorized = forms.BooleanField(
        required=True,
        label="I confirm the organization is authorized to contact this person",
    )

    class Meta:
        model = Lead
        fields = (
            "client_name",
            "business_name",
            "contact_person",
            "phone",
            "email",
            "location",
            "category",
            "address",
            "website_url",
            "notes",
        )


class LeadCallForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["outcome"].choices = [
            (value, label)
            for value, label in Lead.Status.choices
            if value not in (
                Lead.Status.NEW,
                Lead.Status.NOT_CALLED,
                Lead.Status.CONVERTED,
            )
        ]

    class Meta:
        model = LeadCall
        fields = (
            "outcome",
            "client_response",
            "notes",
            "duration_seconds",
            "follow_up_reason",
            "next_follow_up",
        )
        widgets = {
            "notes": forms.Textarea(attrs={"rows": 3, "maxlength": 3000}),
            "client_response": forms.Textarea(attrs={"rows": 2, "maxlength": 2000}),
            "duration_seconds": forms.NumberInput(attrs={"min": "0", "max": "86400"}),
            "follow_up_reason": forms.TextInput(attrs={"maxlength": "240"}),
            "next_follow_up": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def clean(self):
        cleaned = super().clean()
        schedule_required = cleaned.get("outcome") in (
            Lead.Status.FOLLOW_UP,
            Lead.Status.CALL_BACK_LATER,
        )
        if schedule_required and not cleaned.get("next_follow_up"):
            self.add_error("next_follow_up", "Set a date and time for the follow-up.")
        if schedule_required and not cleaned.get("follow_up_reason"):
            self.add_error("follow_up_reason", "Add a reason for this follow-up.")
        elif (
            schedule_required
            and cleaned.get("next_follow_up")
            and cleaned["next_follow_up"] <= timezone.now()
        ):
            self.add_error("next_follow_up", "Choose a future follow-up date and time.")
        if not schedule_required and cleaned.get("next_follow_up"):
            self.add_error("next_follow_up", "Choose Follow-up required to schedule a follow-up.")
        if cleaned.get("outcome") == Lead.Status.DO_NOT_CALL and cleaned.get("next_follow_up"):
            self.add_error("next_follow_up", "Do-not-call leads cannot have a follow-up.")
        return cleaned


class InterestedClientRequestForm(forms.ModelForm):
    service = forms.ChoiceField(
        choices=(
            ("Website Development", "Website development"),
            ("Website Redesign", "Website redesign"),
            ("E-commerce", "E-commerce"),
            ("Portfolio Website", "Portfolio website"),
            ("Application Development", "Application development"),
            ("Cybersecurity", "Cybersecurity"),
            ("Website Security Audit", "Website security audit"),
            ("VAPT", "VAPT"),
            ("Hosting", "Hosting"),
            ("Maintenance", "Maintenance"),
            ("Digital Marketing", "Digital marketing"),
            ("SEO", "SEO"),
            ("Other Services", "Other services"),
        )
    )

    class Meta:
        model = InterestedClientRequest
        fields = (
            "client_name",
            "business_name",
            "contact_number",
            "email",
            "location",
            "business_category",
            "service",
            "existing_website",
            "website_type",
            "estimated_budget",
            "required_features",
            "preferred_completion_date",
            "delivery_timeline",
            "project_requirements",
            "additional_notes",
        )
        widgets = {
            "contact_number": forms.TextInput(attrs={"autocomplete": "tel"}),
            "preferred_completion_date": forms.DateInput(attrs={"type": "date"}),
            "delivery_timeline": forms.TextInput(attrs={"maxlength": "120"}),
            "required_features": forms.Textarea(attrs={"rows": 3}),
            "project_requirements": forms.Textarea(attrs={"rows": 5}),
            "additional_notes": forms.Textarea(attrs={"rows": 3}),
        }

    def clean_contact_number(self):
        number = self.cleaned_data["contact_number"].strip()
        PHONE_VALIDATOR(number)
        return number

    def clean_email(self):
        email = self.cleaned_data.get("email", "").strip().casefold()
        if not email:
            raise forms.ValidationError("Enter the client's email address.")
        return email


class InterestedRequestReviewForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk and self.instance.status != InterestedClientRequest.Status.PENDING:
            self.fields["status"].choices = (
                (self.instance.status, self.instance.get_status_display()),
            )

    class Meta:
        model = InterestedClientRequest
        fields = ("status", "approved_quote", "admin_notes")
        widgets = {
            "approved_quote": forms.NumberInput(attrs={"min": "0", "step": "0.01"}),
            "admin_notes": forms.Textarea(attrs={"rows": 4}),
        }

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("status") == InterestedClientRequest.Status.APPROVED:
            if cleaned.get("approved_quote") is None:
                self.add_error("approved_quote", "Enter the approved quotation.")
        return cleaned


class StaffClientUpdateForm(forms.ModelForm):
    class Meta:
        model = Client
        fields = (
            "name",
            "company",
            "email",
            "phone",
            "address",
            "requirements",
            "notes",
        )
        widgets = {
            "address": forms.Textarea(attrs={"rows": 3}),
            "requirements": forms.Textarea(attrs={"rows": 4}),
            "notes": forms.Textarea(attrs={"rows": 3}),
        }


class StaffGeneratedClientAdminForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.status != Client.Status.ARCHIVED:
            self.fields["status"].choices = [
                choice
                for choice in self.fields["status"].choices
                if choice[0] != Client.Status.ARCHIVED
            ]

    class Meta:
        model = Client
        fields = (
            "name",
            "company",
            "email",
            "phone",
            "address",
            "status",
            "requirements",
            "history",
            "notes",
        )
        widgets = {
            "address": forms.Textarea(attrs={"rows": 3}),
            "requirements": forms.Textarea(attrs={"rows": 4}),
            "history": forms.Textarea(attrs={"rows": 4}),
            "notes": forms.Textarea(attrs={"rows": 3}),
        }


class CommissionRuleForm(forms.ModelForm):
    class Meta:
        model = CommissionRule
        fields = (
            "name",
            "kind",
            "percentage",
            "fixed_amount",
            "employee",
            "project",
            "is_active",
        )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["employee"].queryset = Employee.objects.filter(
            role=Employee.Role.CALLING_EXECUTIVE
        ).order_by("employee_id")

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("kind") == CommissionRule.Kind.PERCENTAGE:
            cleaned["fixed_amount"] = 0
        elif cleaned.get("kind") == CommissionRule.Kind.FIXED:
            cleaned["percentage"] = 0
        return cleaned


class CommissionPaymentForm(forms.Form):
    payment_reference = forms.CharField(max_length=120, required=False)


class EmployeeAdministrativeActionForm(forms.Form):
    action = forms.ChoiceField(
        choices=(
            ("activate", "Activate"),
            ("suspend", "Suspend"),
            ("archive", "Archive"),
            ("restore", "Restore archived"),
            ("revoke_sessions", "Revoke existing sessions"),
            ("reset_password", "Generate temporary password"),
            ("force_password_change", "Require password change"),
            ("delete", "Permanently delete"),
        )
    )


def employee_for_user(user):
    User = get_user_model()
    if (
        not isinstance(user, User)
        or user.is_staff
        or user.is_superuser
        or not user.is_active
    ):
        return None
    return Employee.objects.filter(
        user=user,
        role=Employee.Role.CALLING_EXECUTIVE,
        status=Employee.Status.ACTIVE,
    ).first()
