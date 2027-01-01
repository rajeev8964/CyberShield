from django import forms
from django.contrib.auth import get_user_model
from django.core.validators import RegexValidator
from django.utils import timezone

from .models import (
    CommissionRule,
    Employee,
    InterestedClientRequest,
    Lead,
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
            "employee_id",
            "name",
            "email",
            "phone",
            "joined_at",
            "calling_target",
            "commission_rate",
            "status",
        )
        widgets = {
            "joined_at": forms.DateInput(attrs={"type": "date"}),
            "commission_rate": forms.NumberInput(attrs={"min": "0", "max": "100", "step": "0.01"}),
        }

    def clean_employee_id(self):
        employee_id = self.cleaned_data["employee_id"].strip()
        if not employee_id:
            raise forms.ValidationError("Employee ID is required.")
        User = get_user_model()
        accounts = User._default_manager.filter(
            **{f"{User.USERNAME_FIELD}__iexact": employee_id}
        )
        if self.instance.user_id:
            accounts = accounts.exclude(pk=self.instance.user_id)
        if accounts.exists():
            raise forms.ValidationError("This employee ID is already used as a login.")
        return employee_id

    def clean_phone(self):
        phone = self.cleaned_data["phone"].strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

    def clean_email(self):
        email = self.cleaned_data["email"].strip().casefold()
        duplicates = Employee.objects.filter(email__iexact=email).exclude(pk=self.instance.pk)
        if duplicates.exists():
            raise forms.ValidationError("An employee with this email already exists.")
        User = get_user_model()
        user_accounts = User._default_manager.filter(email__iexact=email)
        if self.instance.user_id:
            user_accounts = user_accounts.exclude(pk=self.instance.user_id)
        if user_accounts.exists():
            raise forms.ValidationError("This email address is already associated with another login.")
        return email


class ExecutiveProfileForm(forms.ModelForm):
    class Meta:
        model = Employee
        fields = ("name", "email", "phone")

    def clean_phone(self):
        phone = self.cleaned_data["phone"].strip()
        if phone:
            PHONE_VALIDATOR(phone)
        return phone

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

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["executive"].queryset = Employee.objects.filter(
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
            user__is_active=True,
        ).order_by("name")


class LeadCallForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["outcome"].choices = [
            (value, label)
            for value, label in Lead.Status.choices
            if value not in (Lead.Status.NEW, Lead.Status.CONVERTED)
        ]

    class Meta:
        model = LeadCall
        fields = ("outcome", "notes", "duration_seconds", "next_follow_up")
        widgets = {
            "notes": forms.Textarea(attrs={"rows": 3, "maxlength": 3000}),
            "duration_seconds": forms.NumberInput(attrs={"min": "0", "max": "86400"}),
            "next_follow_up": forms.DateTimeInput(attrs={"type": "datetime-local"}),
        }

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("outcome") == Lead.Status.FOLLOW_UP and not cleaned.get("next_follow_up"):
            self.add_error("next_follow_up", "Set a date and time for the follow-up.")
        elif (
            cleaned.get("outcome") == Lead.Status.FOLLOW_UP
            and cleaned.get("next_follow_up")
            and cleaned["next_follow_up"] <= timezone.now()
        ):
            self.add_error("next_follow_up", "Choose a future follow-up date and time.")
        if cleaned.get("outcome") != Lead.Status.FOLLOW_UP and cleaned.get("next_follow_up"):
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
            ("Application Development", "Application development"),
            ("Cybersecurity", "Cybersecurity"),
            ("Hosting", "Hosting"),
            ("Maintenance", "Maintenance"),
            ("Digital Marketing", "Digital marketing"),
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
            "service",
            "existing_website",
            "website_type",
            "estimated_budget",
            "required_features",
            "preferred_completion_date",
            "project_requirements",
            "additional_notes",
        )
        widgets = {
            "contact_number": forms.TextInput(attrs={"autocomplete": "tel"}),
            "preferred_completion_date": forms.DateInput(attrs={"type": "date"}),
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


class CommissionRuleForm(forms.ModelForm):
    class Meta:
        model = CommissionRule
        fields = ("name", "kind", "percentage", "fixed_amount", "is_active")

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("kind") == CommissionRule.Kind.PERCENTAGE:
            cleaned["fixed_amount"] = 0
        elif cleaned.get("kind") == CommissionRule.Kind.FIXED:
            cleaned["percentage"] = 0
        return cleaned


class CommissionPaymentForm(forms.Form):
    payment_reference = forms.CharField(max_length=120, required=False)


def employee_for_user(user):
    User = get_user_model()
    if (
        not isinstance(user, User)
        or user.is_staff
        or user.is_superuser
    ):
        return None
    return Employee.objects.filter(
        user=user,
        role=Employee.Role.CALLING_EXECUTIVE,
        status=Employee.Status.ACTIVE,
    ).first()
