from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from django.views.defaults import server_error

from cybershield_site import urls


class NewYearPopupLoadingTests(SimpleTestCase):
    @override_settings(NEW_YEAR_POPUP_ENABLED=True)
    def test_homepage_loads_popup_when_enabled_before_cutoff(self):
        before_cutoff = urls.NEW_YEAR_POPUP_DISABLES_AT - timedelta(seconds=1)
        with patch.object(urls.timezone, "now", return_value=before_cutoff):
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "new-year-2027/popup.js")
        self.assertContains(response, "new-year-2027/popup.css")

    @override_settings(NEW_YEAR_POPUP_ENABLED=False)
    def test_disabled_popup_is_not_injected(self):
        with patch.object(urls.timezone, "now", return_value=timezone.now()):
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "new-year-2027/popup.js")

    @override_settings(NEW_YEAR_POPUP_ENABLED=True)
    def test_popup_is_not_loaded_at_or_after_ist_cutoff(self):
        with patch.object(
            urls.timezone, "now", return_value=urls.NEW_YEAR_POPUP_DISABLES_AT
        ):
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "new-year-2027/popup.js")

    @override_settings(NEW_YEAR_POPUP_ENABLED=True)
    def test_missing_module_folder_leaves_homepage_without_loader(self):
        with TemporaryDirectory() as temporary_directory:
            (Path(temporary_directory) / "index.html").write_text(
                "<!doctype html><html></html>", encoding="utf-8"
            )
            with override_settings(BASE_DIR=Path(temporary_directory)):
                response = self.client.get("/")

            self.assertEqual(response.status_code, 200)
            self.assertNotContains(response, "new-year-2027/popup.js")
            response.close()

    @override_settings(NEW_YEAR_POPUP_ENABLED=True)
    def test_missing_module_assets_do_not_inject_loader(self):
        with patch.object(urls, "_new_year_popup_assets_available", return_value=False):
            response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "new-year-2027/popup.js")


class CrawlerIndexingHeadersTests(TestCase):
    def test_admin_and_api_responses_are_not_indexed(self):
        for path in ("/admin/login/", "/api/services/"):
            with self.subTest(path=path):
                response = self.client.get(path)

                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response["X-Robots-Tag"],
                    "noindex, nofollow, noarchive",
                )

    def test_public_homepage_remains_indexable(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("X-Robots-Tag", response)


class BrandedErrorPageTests(SimpleTestCase):
    @override_settings(DEBUG=False)
    def test_not_found_and_server_error_use_branded_pages(self):
        not_found = self.client.get("/missing-a-real-page/")
        self.assertEqual(not_found.status_code, 404)
        self.assertContains(not_found, "Cyber Shield", status_code=404)
        self.assertContains(not_found, "We couldn't find that page.", status_code=404)

        error = server_error(RequestFactory().get("/"))
        self.assertEqual(error.status_code, 500)
        self.assertContains(error, "Cyber Shield", status_code=500)
        self.assertContains(
            error,
            "We couldn't complete that request.",
            status_code=500,
        )


class PublicAssetTests(SimpleTestCase):
    def test_optimized_webp_images_are_served_and_cacheable(self):
        for path in (
            "/shield.webp",
            "/rajeev-rathour.webp",
            "/vaishnavi-tour-and-travels.webp",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)

                self.assertEqual(response.status_code, 200)
                self.assertEqual(response["Content-Type"], "image/webp")
                self.assertIn("max-age=86400", response["Cache-Control"])
                response.close()
