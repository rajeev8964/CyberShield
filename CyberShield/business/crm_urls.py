from django.urls import path

from . import crm_views


app_name = "crm"

urlpatterns = [
    path("staff/login/", crm_views.staff_login, name="login"),
    path("staff/logout/", crm_views.staff_logout, name="logout"),
    path("staff/forgot-password/", crm_views.staff_forgot_password, name="forgot-password"),
    path("staff/dashboard/", crm_views.executive_dashboard, name="dashboard"),
    path("staff/profile/", crm_views.executive_profile, name="profile"),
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
