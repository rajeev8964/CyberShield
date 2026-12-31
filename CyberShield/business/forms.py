from django import forms
from django.utils import timezone

from .models import Client, ClientFeedback, Enquiry, Project, ProjectDocument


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


class ClientFeedbackForm(forms.Form):
    idempotency_key = forms.UUIDField()
    client_name = forms.CharField(max_length=80)
    email = forms.EmailField(max_length=120)
    company = forms.CharField(max_length=120, required=False)
    service = forms.CharField(max_length=120)
    project_reference = forms.CharField(max_length=80, required=False)
    rating = forms.ChoiceField(choices=[(str(i), f"{i} star") for i in range(1, 6)])
    feedback = forms.CharField(max_length=1500)
    consent = forms.BooleanField(required=True)
    website_url = forms.CharField(max_length=200, required=False)

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("website_url"):
            raise forms.ValidationError("Unable to process this submission.")
        return cleaned


class ClientDashboardForm(forms.ModelForm):
    class Meta:
        model = Client
        fields = (
            "client_id",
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


class EnquiryDashboardForm(forms.ModelForm):
    class Meta:
        model = Enquiry
        fields = ("status", "priority", "admin_response")
        widgets = {
            "admin_response": forms.Textarea(attrs={"rows": 5}),
        }


class ClientFeedbackDashboardForm(forms.ModelForm):
    class Meta:
        model = ClientFeedback
        fields = ("status", "verified", "admin_notes")
        widgets = {
            "admin_notes": forms.Textarea(attrs={"rows": 5}),
        }

    def clean(self):
        cleaned = super().clean()
        if (
            cleaned.get("status") == ClientFeedback.Status.APPROVED
            and (not cleaned.get("verified") or not self.instance.consent)
        ):
            raise forms.ValidationError(
                "Approved feedback requires explicit consent and admin verification."
            )
        return cleaned


class ProjectDashboardForm(forms.ModelForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for field_name in (
            "project_code",
            "budget",
            "advance_payment",
            "pending_payment",
            "commercial_status",
            "github_url",
            "demo_url",
            "production_url",
        ):
            self.fields[field_name].required = False

    class Meta:
        model = Project
        fields = (
            "project_code",
            "client",
            "name",
            "requirements",
            "service_category",
            "budget",
            "advance_payment",
            "pending_payment",
            "commercial_status",
            "github_url",
            "demo_url",
            "production_url",
            "status",
            "progress",
            "start_date",
            "deadline",
        )
        widgets = {
            "requirements": forms.Textarea(attrs={"rows": 5}),
            "start_date": forms.DateInput(attrs={"type": "date"}),
            "deadline": forms.DateInput(attrs={"type": "date"}),
        }


class ProjectDocumentDashboardForm(forms.ModelForm):
    class Meta:
        model = ProjectDocument
        fields = ("title", "file")
