from django import forms
from django.utils import timezone

from .models import Client, Employee, Enquiry, Project


class MultipleFileInput(forms.ClearableFileInput):
    allow_multiple_selected = True


class ContactEnquiryForm(forms.Form):
    idempotency_key = forms.UUIDField()
    request_type = forms.ChoiceField(choices=Enquiry.RequestType.choices)
    fullName = forms.CharField(max_length=80)
    email = forms.EmailField(max_length=120)
    phone = forms.RegexField(
        regex=r"^[0-9+() -]{8,20}$",
        max_length=20,
        error_messages={"invalid": "Enter a valid phone number."},
    )
    company = forms.CharField(max_length=120, required=False)
    service = forms.CharField(max_length=120)
    budget = forms.CharField(max_length=40, required=False)
    subject = forms.CharField(max_length=160)
    message = forms.CharField(max_length=1500)
    targetWebsite = forms.URLField(max_length=180, required=False)
    authorized = forms.BooleanField(required=False)
    preferredTime = forms.DateTimeField(required=False)
    privacy = forms.BooleanField(required=True)
    website_url = forms.CharField(max_length=200, required=False)

    def clean(self):
        cleaned = super().clean()
        request_type = cleaned.get("request_type")
        if cleaned.get("website_url"):
            raise forms.ValidationError("Unable to process this submission.")
        if request_type == Enquiry.RequestType.SECURITY_AUDIT:
            if not cleaned.get("targetWebsite"):
                self.add_error("targetWebsite", "Enter the website authorized for review.")
            if not cleaned.get("authorized"):
                self.add_error("authorized", "Confirm that you own or represent the website owner.")
        if request_type == Enquiry.RequestType.CONSULTATION:
            preferred_time = cleaned.get("preferredTime")
            if not preferred_time:
                self.add_error("preferredTime", "Choose a preferred meeting date and time.")
            elif preferred_time <= timezone.localtime():
                self.add_error("preferredTime", "Choose a future date and time.")
        return cleaned


class ProjectCreateForm(forms.ModelForm):
    client = forms.ModelChoiceField(
        queryset=Client.objects.all(),
        required=False,
    )
    assigned_employee = forms.ModelChoiceField(
        queryset=Employee.objects.filter(status=Employee.Status.ACTIVE),
        required=False,
        label="Assigned employee",
    )
    enquiry_id = forms.IntegerField(
        required=False,
        widget=forms.HiddenInput,
    )
    attachments = forms.FileField(
        required=False,
        widget=MultipleFileInput,
        help_text="PDF attachments only, up to 25 MB each.",
    )

    class Meta:
        model = Project
        fields = (
            "name",
            "client",
            "service_category",
            "requirements",
            "start_date",
            "deadline",
            "budget",
            "payment_status",
            "priority",
            "status",
        )
        labels = {
            "name": "Project name",
            "requirements": "Project description",
            "service_category": "Service category",
            "start_date": "Start date",
            "deadline": "Deadline",
            "budget": "Budget (INR)",
            "payment_status": "Payment status",
            "priority": "Priority",
            "status": "Project status",
        }
        widgets = {
            "requirements": forms.Textarea(attrs={"rows": 4}),
            "start_date": forms.DateInput(attrs={"type": "date"}),
            "deadline": forms.DateInput(attrs={"type": "date"}),
        }

    def __init__(
        self,
        *args,
        client_queryset=None,
        employee_queryset=None,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        if client_queryset is not None:
            self.fields["client"].queryset = client_queryset
        if employee_queryset is not None:
            self.fields["assigned_employee"].queryset = employee_queryset
        if not self.is_bound:
            self.initial.setdefault("status", Project.Status.PENDING)
            self.initial.setdefault("payment_status", Project.PaymentStatus.UNPAID)
            self.initial.setdefault("priority", Project.Priority.NORMAL)
            self.initial.setdefault(
                "service_category",
                Project.ServiceCategory.WEBSITE_DEVELOPMENT,
            )

    def clean(self):
        cleaned_data = super().clean()
        client = cleaned_data.get("client")
        enquiry_id = cleaned_data.get("enquiry_id")
        name = (cleaned_data.get("name") or "").strip()
        start_date = cleaned_data.get("start_date")
        deadline = cleaned_data.get("deadline")

        if not client and not enquiry_id:
            self.add_error("client", "Select a client or create from a client request.")
        if start_date and deadline and deadline < start_date:
            self.add_error("deadline", "Deadline cannot be before the start date.")
        if client and name and Project.objects.filter(
            client=client,
            name__iexact=name,
        ).exists():
            self.add_error("name", "A project with this name already exists for this client.")
        return cleaned_data

    def save(self, commit=True):
        project = super().save(commit=False)
        employee = self.cleaned_data.get("assigned_employee")
        if commit:
            project.save()
            if employee:
                project.employees.add(employee)
        return project
