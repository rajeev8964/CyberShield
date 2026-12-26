from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse

from .models import AdminLoginThrottle


class AdminAuthenticationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_superuser(
            username="rathorrajeev089@gmail.com",
            email="rathorrajeev089@gmail.com",
            password="Secure-test-Password-928!",
        )

    def test_dashboard_redirects_unauthenticated_user_to_login(self):
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response["Location"])

    def test_owner_session_persists_and_logout_clears_access(self):
        login = self.client.post(
            "/admin/login/",
            {"username": self.owner.username, "password": "Secure-test-Password-928!"},
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(self.client.get("/admin/").status_code, 200)

        logout = self.client.post("/admin/logout/")
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/admin/").status_code, 302)

    def test_login_is_rate_limited(self):
        for _ in range(5):
            response = self.client.post(
                "/admin/login/",
                {"username": self.owner.username, "password": "wrong-password"},
            )
            self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/admin/login/",
            {"username": self.owner.username, "password": "Secure-test-Password-928!"},
        )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(AdminLoginThrottle.objects.count(), 1)

    @override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
    def test_password_reset_uses_registered_email(self):
        response = self.client.post(
            reverse("admin_password_reset"),
            {"email": self.owner.email},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("admin_password_reset_done"))
