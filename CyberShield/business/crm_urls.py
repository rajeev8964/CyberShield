from django.urls import path

from . import crm_views


app_name = "crm"

urlpatterns = [
    path("staff/login/", crm_views.staff_login, name="login"),
    path("staff/logout/", crm_views.staff_logout, name="logout"),
    path("staff/forgot-password/", crm_views.staff_forgot_password, name="forgot-password"),
    path("staff/dashboard/", crm_views.executive_dashboard, name="dashboard"),
    path("staff/profile/", crm_views.executive_profile, name="profile"),
    path("staff/profile/photo/", crm_views.staff_profile_photo, name="profile-photo"),
    path("staff/leads/", crm_views.staff_leads, name="leads"),
          path(
        "staff/assignments/<int:pk>/leads/add/",
        crm_views.staff_assignment_lead_create,
        name="assignment-lead-add",
    ),
    path(
        "staff/assignments/<int:pk>/complete/",
        crm_views.staff_assignment_complete,
        name="assignment-complete",
    ),
    path(
        "staff/assignments/<int:pk>/documents/<int:document_pk>/",
        crm_views.staff_assignment_document_preview,
        name="assignment-document-preview",
    ),
    path(
        "staff/assignments/<int:pk>/documents/<int:document_pk>/download/",
        crm_views.staff_assignment_document_download,
        name="assignment-document-download",
    ),
    path("staff/call-history/", crm_views.staff_call_history, name="call-history"),
    path("staff/follow-ups/", crm_views.staff_follow_ups, name="follow-ups"),
    path("staff/clients/", crm_views.staff_clients, name="clients"),
    path("staff/clients/<int:pk>/", crm_views.staff_client_edit, name="client-edit"),
    path("staff/commission/", crm_views.staff_commission, name="commission"),
    path("staff/notifications/", crm_views.staff_notifications, name="notifications"),
    path("staff/settings/", crm_views.staff_settings, name="settings"),
    path("staff/change-password/", crm_views.executive_change_password, name="change-password"),
    path("staff/leads/<int:pk>/call/", crm_views.lead_call, name="lead-call"),
    path(
        "staff/leads/<int:pk>/interested/",
        crm_views.submit_interest_request,
        name="interest-request",
    ),
    path(
        "staff/notifications/<int:pk>/read/",
        crm_views.mark_notification_read,
        name="notification-read",
    ),
]
