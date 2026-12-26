from django import forms
from django.utils import timezone

from .models import Enquiry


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
