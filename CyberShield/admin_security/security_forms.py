from django import forms
from .models import SecurityPolicy


class SecurityPolicyForm(forms.ModelForm):
    class Meta:
        model = SecurityPolicy
        fields = (
            "password_min_length",
            "max_failed_login_attempts",
            "login_lockout_minutes",
            "session_timeout_minutes",
            "mfa_required",
        )

    def clean_password_min_length(self):
        value = self.cleaned_data["password_min_length"]
        if value < 12:
            raise forms.ValidationError("Password length cannot be set below 12.")
        return value

    def clean_session_timeout_minutes(self):
        value = self.cleaned_data["session_timeout_minutes"]
        if value < 5:
            raise forms.ValidationError("Session timeout cannot be shorter than 5 minutes.")
        return value

    def clean_mfa_required(self):
        return self.cleaned_data["mfa_required"]
