import logging
from smtplib import SMTPException

from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm
from django.contrib.auth.forms import PasswordResetForm, SetPasswordForm
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.core.mail import EmailMultiAlternatives
from django.template import loader

from .email_backend import EmailDeliveryError


logger = logging.getLogger(__name__)


class PasswordResetDeliveryError(RuntimeError):
    pass


class AdminPasswordResetForm(PasswordResetForm):
    def get_users(self, email):
        return (
            user for user in super().get_users(email)
            if user.is_staff
        )

    def send_mail(
        self,
        subject_template_name,
        email_template_name,
        context,
        from_email,
        to_email,
        html_email_template_name=None,
    ):
        subject = loader.render_to_string(subject_template_name, context)
        subject = "".join(subject.splitlines())
        body = loader.render_to_string(email_template_name, context)
        message = EmailMultiAlternatives(subject, body, from_email, [to_email])
        if html_email_template_name is not None:
            html_body = loader.render_to_string(html_email_template_name, context)
            message.attach_alternative(html_body, "text/html")

        try:
            delivered = message.send(fail_silently=False)
        except (EmailDeliveryError, ImproperlyConfigured, OSError, SMTPException) as exc:
            logger.error(
                "Admin password reset email delivery failed (%s).",
                type(exc).__name__,
            )
            raise PasswordResetDeliveryError(
                "Admin password reset email delivery failed."
            ) from None
        if delivered != 1:
            logger.error("Admin password reset email backend did not accept the message.")
            raise PasswordResetDeliveryError(
                "Admin password reset email delivery failed."
            )
        return delivered


class AdminLoginForm(AdminAuthenticationForm):
    remember_me = forms.BooleanField(required=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["username"].label = "Email address"
        self.fields["username"].widget = forms.EmailInput(
            attrs={
                "autocomplete": "username",
                "autocapitalize": "none",
                "spellcheck": "false",
                "class": "auth-input",
            }
        )
        self.fields["password"].widget.attrs.update(
            {
                "autocomplete": "current-password",
                "class": "auth-input",
            }
        )
        self.fields["remember_me"].widget.attrs["class"] = "auth-checkbox"


class AdminSetPasswordForm(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["new_password1"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "auth-input",
            }
        )
        self.fields["new_password2"].widget.attrs.update(
            {
                "autocomplete": "new-password",
                "class": "auth-input",
            }
        )

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("new_password1")
        if password and self.user.check_password(password):
            self.add_error(
                "new_password2",
                ValidationError(
                    "Choose a password different from your current password."
                ),
            )
        return cleaned_data
