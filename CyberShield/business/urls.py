from django.urls import path

from .views import (
    csrf_token,
    published_client_feedback,
    service_directory,
    submit_client_feedback,
    submit_contact_enquiry,
)


app_name = "business"
urlpatterns = [
    path("csrf/", csrf_token, name="contact-csrf"),
    path("services/", service_directory, name="service-directory"),
    path("contact/", submit_contact_enquiry, name="contact-submit"),
    path("feedback/published/", published_client_feedback, name="feedback-published"),
    path("feedback/", submit_client_feedback, name="feedback-submit"),
]
