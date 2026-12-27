from pathlib import Path
from xml.etree import ElementTree as ET

from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.http import FileResponse, Http404, HttpResponse
from django.urls import include, path, reverse, reverse_lazy
from django.views.generic.base import RedirectView

from business.views import private_file_download

SITE_FILES = {
    "index.html": "index.html",
    "contact.html": "contact.html",
    "logo.svg": "logo.svg",
    "shield.png": "shield.png",
    "rajeev-rathour.png": "rajeev-rathour.png",
}


def serve_site_file(request, filename):
    if filename not in SITE_FILES:
        raise Http404
    file_path = Path(settings.BASE_DIR, SITE_FILES[filename])
    if not file_path.is_file():
        raise Http404
    return FileResponse(file_path.open("rb"))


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
    path("admin/password_reset/", auth_views.PasswordResetView.as_view(
        template_name="registration/password_reset_form.html",
        email_template_name="registration/password_reset_email.txt",
        success_url=reverse_lazy("admin_password_reset_done"),
    ), name="admin_password_reset"),
    path("admin/password_reset/done/", auth_views.PasswordResetDoneView.as_view(
        template_name="registration/password_reset_done.html",
    ), name="admin_password_reset_done"),
    path("admin/reset/<uidb64>/<token>/", auth_views.PasswordResetConfirmView.as_view(
        template_name="registration/password_reset_confirm.html",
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
    path("admin/", admin.site.urls),
    path("", serve_site_file, {"filename": "index.html"}, name="home"),
    path("contact/", serve_site_file, {"filename": "contact.html"}, name="contact"),
    path("<str:filename>", serve_site_file, name="site-file"),
]
