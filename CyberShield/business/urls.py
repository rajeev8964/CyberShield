from django.urls import path

from .views import (
    admin_project_create,
    csrf_token,
    service_directory,
    submit_contact_enquiry,
)


app_name = "business"
urlpatterns = [
    path("csrf/", csrf_token, name="contact-csrf"),
    path("services/", service_directory, name="service-directory"),
    path("contact/", submit_contact_enquiry, name="contact-submit"),
    path("admin/project/create/", admin_project_create, name="admin-project-create"),
]
