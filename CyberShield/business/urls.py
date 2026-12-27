from django.urls import path

from .views import csrf_token, service_directory, submit_contact_enquiry


app_name = "business"
urlpatterns = [
    path("csrf/", csrf_token, name="contact-csrf"),
    path("services/", service_directory, name="service-directory"),
    path("contact/", submit_contact_enquiry, name="contact-submit"),
]
