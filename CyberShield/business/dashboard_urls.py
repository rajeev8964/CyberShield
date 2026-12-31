from django.urls import path
from django.views.generic.base import RedirectView

from .dashboard_views import (
    client_form,
    client_list,
    convert_enquiry_to_project,
    feedback_detail,
    feedback_list,
    enquiry_detail,
    enquiry_list,
    project_create,
    project_detail,
    project_list,
    security_policy_view,
    settings_view,
)


app_name = "dashboard"

urlpatterns = [
    path(
        "",
        RedirectView.as_view(pattern_name="admin:index", permanent=False),
        name="index",
    ),
    path("clients/", client_list, name="client-list"),
    path("clients/add/", client_form, name="client-add"),
    path("clients/<int:pk>/", client_form, name="client-detail"),
    path("clients/<str:status_filter>/", client_list, name="client-list-status"),
    path("requests/", enquiry_list, {"new_only": True}, name="request-list"),
    path("requests/<str:folder>/", enquiry_list, name="request-list-folder"),
    path("enquiries/", enquiry_list, name="enquiry-list"),
    path("enquiries/<int:pk>/", enquiry_detail, name="enquiry-detail"),
    path(
        "enquiries/<int:pk>/convert/",
        convert_enquiry_to_project,
        name="enquiry-convert",
    ),
    path("enquiries/<str:folder>/", enquiry_list, name="enquiry-list-folder"),
    path("feedback/", feedback_list, name="feedback-list"),
    path("feedback/<int:pk>/", feedback_detail, name="feedback-detail"),
    path("feedback/<str:status_filter>/", feedback_list, name="feedback-list-status"),
    path("projects/", project_list, name="project-list"),
    path("projects/add/", project_create, name="project-add"),
    path("projects/<str:status_filter>/", project_list, name="project-list-status"),
    path("projects/detail/<int:pk>/", project_detail, name="project-detail"),
    path("settings/", settings_view, name="settings"),
    path("security/", security_policy_view, name="security-policy"),
]
