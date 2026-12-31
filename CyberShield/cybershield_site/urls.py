from datetime import datetime, timezone as datetime_timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.http import FileResponse, Http404, HttpResponse
from django.templatetags.static import static
from django.urls import include, path, reverse, reverse_lazy
from django.utils import timezone
from django.views.generic.base import RedirectView

from admin_security.forms import AdminPasswordResetForm, AdminSetPasswordForm
from admin_security.views import (
    AdminPasswordResetConfirmView,
    AdminPasswordResetDoneView,
    AdminPasswordResetView,
)
from admin_security.recovery_views import AdminRecoveryEmailVerificationView
from business.dashboard_views import admin_index
from business.views import private_file_download

SITE_FILES = {
    "index.html": "index.html",
    "contact.html": "contact.html",
    "logo.svg": "logo.svg",
    "shield.png": "shield.png",
    "shield.webp": "shield.webp",
    "rajeev-rathour.png": "rajeev-rathour.png",
    "rajeev-rathour.webp": "rajeev-rathour.webp",
    "vinit-jatola-profile.webp": "vinit-jatola-profile.webp",
    "vaibhav-shukla-profile.webp": "vaibhav-shukla-profile.webp",
    "vaishnavi-tour-and-travels.webp": "vaishnavi-tour-and-travels.webp",
}

IMAGE_FILES = {
    "logo.svg",
    "shield.png",
    "shield.webp",
    "rajeev-rathour.png",
    "rajeev-rathour.webp",
    "vinit-jatola-profile.webp",
    "vaibhav-shukla-profile.webp",
    "vaishnavi-tour-and-travels.webp",
}

NEW_YEAR_POPUP_DISABLES_AT = datetime(
    2027, 1, 7, 18, 30, tzinfo=datetime_timezone.utc
)


def _new_year_popup_assets_available():
    module_dir = Path(settings.BASE_DIR, "static", "new-year-2027")
    return (module_dir / "popup.js").is_file() and (module_dir / "popup.css").is_file()


def _new_year_popup_should_load():
    return (
        getattr(settings, "NEW_YEAR_POPUP_ENABLED", False)
        and timezone.now() < NEW_YEAR_POPUP_DISABLES_AT
        and _new_year_popup_assets_available()
    )


def serve_site_file(request, filename):
    if filename not in SITE_FILES:
        raise Http404
    file_path = Path(settings.BASE_DIR, SITE_FILES[filename])
    if not file_path.is_file():
        raise Http404

    content_type = (
        "image/webp"
        if filename
        in {
            "shield.webp",
            "rajeev-rathour.webp",
            "vinit-jatola-profile.webp",
            "vaibhav-shukla-profile.webp",
            "vaishnavi-tour-and-travels.webp",
        }
        else None
    )
    if filename == "index.html" and _new_year_popup_should_load():
        content = file_path.read_text(encoding="utf-8")
        loader = (
            '<script defer src="'
            + static("new-year-2027/popup.js")
            + '" data-stylesheet="'
            + static("new-year-2027/popup.css")
            + '"></script>'
        )
        content = content.replace("</html>", loader + "</html>", 1)
        response = HttpResponse(content, content_type="text/html; charset=utf-8")
    else:
        response = FileResponse(file_path.open("rb"), content_type=content_type)
    if filename in IMAGE_FILES:
        # Cache large, unchanged image assets so repeat visits do not download them again.
        response["Cache-Control"] = "public, max-age=86400, stale-while-revalidate=604800"
    else:
        # Serve a fresh page quickly from the browser cache while revalidating in the background.
        response["Cache-Control"] = "public, max-age=60, stale-while-revalidate=86400"
    return response


PUBLIC_ORIGIN = "https://cybershield-company.onrender.com"
VERIFICATION_FILE = "google00746359880680c5.html"


def google_verification(request):
    return HttpResponse("google-site-verification: " + VERIFICATION_FILE,
                        content_type="text/html; charset=utf-8")


def robots_txt(request):
    return HttpResponse(
        "User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /api/\n"
        f"Sitemap: {PUBLIC_ORIGIN}/sitemap.xml\n",
        content_type="text/plain; charset=utf-8",
    )


def public_sitemap(request):
    root = ET.Element("urlset", xmlns="http://www.sitemaps.org/schemas/sitemap/0.9")
    for name in ("home", "contact"):
        entry = ET.SubElement(root, "url")
        ET.SubElement(entry, "loc").text = PUBLIC_ORIGIN + reverse(name)
    return HttpResponse(ET.tostring(root, encoding="utf-8", xml_declaration=True),
                        content_type="application/xml; charset=utf-8")


urlpatterns = [
    path(VERIFICATION_FILE, google_verification),
    path("robots.txt", robots_txt),
    path("sitemap.xml", public_sitemap),
    path(
        "admin/recovery/verify/<uidb64>/<token>/",
        AdminRecoveryEmailVerificationView.as_view(),
        name="admin_recovery_email_verify",
    ),
    path("admin/password_reset/", AdminPasswordResetView.as_view(
        template_name="registration/password_reset_form.html",
        form_class=AdminPasswordResetForm,
        email_template_name="registration/password_reset_email.txt",
        html_email_template_name="registration/password_reset_email.html",
        subject_template_name="registration/password_reset_subject.txt",
        extra_email_context={
            "support_email": settings.DEFAULT_FROM_EMAIL,
            "timeout_minutes": max(
                1, (settings.PASSWORD_RESET_TIMEOUT + 59) // 60
            ),
        },
        success_url=reverse_lazy("admin_password_reset_done"),
    ), name="admin_password_reset"),
    path("admin/password_reset/done/", AdminPasswordResetDoneView.as_view(
        template_name="registration/password_reset_done.html",
    ), name="admin_password_reset_done"),
    path("admin/reset/<uidb64>/<token>/", AdminPasswordResetConfirmView.as_view(
        template_name="registration/password_reset_confirm.html",
        form_class=AdminSetPasswordForm,
        success_url=reverse_lazy("admin_password_reset_complete"),
    ), name="admin_password_reset_confirm"),
    path("admin/reset/done/", auth_views.PasswordResetCompleteView.as_view(
        template_name="registration/password_reset_complete.html",
    ), name="admin_password_reset_complete"),
    path("admin/login", RedirectView.as_view(url="/admin/login/", permanent=False)),
    path(
        "admin/private/<str:kind>/<int:pk>/download/",
        private_file_download,
        name="private-download",
    ),
    path("api/", include("business.urls")),
    path(
        "admin/dashboard",
        RedirectView.as_view(pattern_name="admin:index", permanent=False),
    ),
    path("admin/dashboard/", include("business.dashboard_urls")),
    path("admin/", admin_index),
    path("admin/", admin.site.urls),
    path("", serve_site_file, {"filename": "index.html"}, name="home"),
    path("contact/", serve_site_file, {"filename": "contact.html"}, name="contact"),
    path("<str:filename>", serve_site_file, name="site-file"),
]
