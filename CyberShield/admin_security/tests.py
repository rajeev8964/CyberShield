from io import StringIO
from datetime import datetime, timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.tokens import default_token_generator
from django.conf import settings
from django.core import mail
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils.http import urlsafe_base64_encode
from django.utils.encoding import force_bytes
from django.core.management import call_command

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

    @override_settings(
        DEBUG=False,
        SECURE_SSL_REDIRECT=True,
        SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"),
        ALLOWED_HOSTS=["cybershield.onrender.com"],
    )
    def test_render_https_proxy_header_is_recognized(self):
        response = self.client.get(
            "/",
            HTTP_HOST="cybershield.onrender.com",
            HTTP_X_FORWARDED_PROTO="https",
        )
        self.assertEqual(response.status_code, 200)

        redirect = self.client.get("/", HTTP_HOST="cybershield.onrender.com")
        self.assertEqual(redirect.status_code, 301)
        self.assertTrue(redirect["Location"].startswith("https://"))

    def test_login_route_and_password_reset_link_are_available(self):
        response = self.client.get("/admin/login")
        self.assertIn(response.status_code, (301, 302))
        self.assertEqual(response["Location"], "/admin/login/")
        login_page = self.client.get("/admin/login/")
        self.assertEqual(login_page.status_code, 200)
        self.assertContains(login_page, "/admin/password_reset/")
        self.assertEqual(
            login_page.context["form"].fields["username"].widget.input_type,
            "email",
        )
        secure_login_page = self.client.get("/admin/login/", secure=True)
        self.assertContains(secure_login_page, "Secure HTTPS connection")

    def test_owner_session_persists_and_logout_clears_access(self):
        login = self.client.post(
            "/admin/login/",
            {"username": self.owner.username, "password": "Secure-test-Password-928!"},
        )
        self.assertEqual(login.status_code, 302)
        dashboard = self.client.get("/admin/")
        self.assertEqual(dashboard.status_code, 200)
        self.assertContains(dashboard, "Users")
        self.assertContains(dashboard, "Groups")

        logout = self.client.post("/admin/logout/")
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/admin/").status_code, 302)

    def test_remember_me_controls_admin_session_expiry(self):
        response = self.client.post(
            "/admin/login/",
            {
                "username": self.owner.username,
                "password": "Secure-test-Password-928!",
                "remember_me": "on",
            },
        )
        self.assertEqual(response.status_code, 302)
        session = self.client.session
        self.assertFalse(session.get_expire_at_browser_close())
        self.assertEqual(session.get_expiry_age(), settings.SESSION_COOKIE_AGE)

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
        self.assertContains(response, "Too many unsuccessful attempts", status_code=429)

    def test_owner_setup_creates_hashed_superuser_without_public_registration(self):
        password = "Initial-Owner-Password-481!"
        self.owner.delete()
        with patch(
            "admin_security.management.commands.create_owner.getpass",
            side_effect=[password, password],
        ):
            call_command("create_owner", stdout=StringIO())
        owner = get_user_model().objects.get(email="rathorrajeev089@gmail.com")
        self.assertTrue(owner.is_staff)
        self.assertTrue(owner.is_superuser)
        self.assertNotEqual(owner.password, password)
        self.assertTrue(owner.check_password(password))

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        EMAIL_HOST="smtp.cybershield.test",
        EMAIL_HOST_USER="test-sender",
        EMAIL_HOST_PASSWORD="test-only",
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
        ALLOWED_HOSTS=["cybershield.test", "testserver"],
    )
    def test_password_reset_uses_registered_email(self):
        response = self.client.post(
            reverse("admin_password_reset"),
            {"email": self.owner.email},
            secure=True,
            HTTP_HOST="cybershield.test",
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response["Location"], reverse("admin_password_reset_done"))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [self.owner.email])
        self.assertEqual(mail.outbox[0].alternatives[0][1], "text/html")
        self.assertIn(
            "https://cybershield.test/admin/reset/",
            mail.outbox[0].alternatives[0][0],
        )

        existing_session = Client()
        existing_session.post(
            "/admin/login/",
            {"username": self.owner.username, "password": "Secure-test-Password-928!"},
        )
        self.assertEqual(existing_session.get("/admin/").status_code, 200)
        self.owner.refresh_from_db()

        uid = urlsafe_base64_encode(force_bytes(self.owner.pk))
        token = default_token_generator.make_token(self.owner)
        reset_url = reverse(
            "admin_password_reset_confirm",
            kwargs={"uidb64": uid, "token": token},
        )
        first_visit = self.client.get(
            reset_url,
            secure=True,
            HTTP_HOST="cybershield.test",
        )
        self.assertEqual(first_visit.status_code, 302)
        confirm_url = first_visit["Location"]
        self.assertEqual(
            self.client.get(
                confirm_url,
                secure=True,
                HTTP_HOST="cybershield.test",
            ).status_code,
            200,
        )
        unchanged = self.client.post(
            confirm_url,
            {
                "new_password1": "Secure-test-Password-928!",
                "new_password2": "Secure-test-Password-928!",
            },
            secure=True,
            HTTP_HOST="cybershield.test",
        )
        self.assertContains(unchanged, "different from your current password")
        updated = self.client.post(
            confirm_url,
            {
                "new_password1": "New-Owner-Password-382!",
                "new_password2": "New-Owner-Password-382!",
            },
            secure=True,
            HTTP_HOST="cybershield.test",
        )
        self.assertEqual(updated.status_code, 302)
        self.assertTrue(
            get_user_model().objects.get(pk=self.owner.pk).check_password(
                "New-Owner-Password-382!"
            )
        )
        self.assertEqual(existing_session.get("/admin/").status_code, 302)
        self.assertFalse(
            existing_session.login(
                username=self.owner.username,
                password="Secure-test-Password-928!",
            )
        )
        self.assertTrue(
            existing_session.login(
                username=self.owner.username,
                password="New-Owner-Password-382!",
            )
        )
        self.assertContains(
            self.client.get(
                reset_url,
                secure=True,
                HTTP_HOST="cybershield.test",
            ),
            "invalid, expired, or has already been used",
        )

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        DEFAULT_FROM_EMAIL="Cyber Shield <admin@localhost>",
    )
    def test_unconfigured_email_shows_generic_pending_state_without_sending(self):
        for address in (self.owner.email, "unknown@example.test"):
            response = self.client.post(
                reverse("admin_password_reset"),
                {"email": address},
            )
            self.assertRedirects(response, reverse("admin_password_reset_done"))
            done = self.client.get(reverse("admin_password_reset_done"))
            self.assertContains(done, "No email was sent")
            self.assertContains(done, "same whether or not")
        self.assertEqual(len(mail.outbox), 0)

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        DEFAULT_FROM_EMAIL="Cyber Shield <admin@localhost>",
    )
    def test_password_reset_requests_are_rate_limited(self):
        for _ in range(5):
            response = self.client.post(
                reverse("admin_password_reset"),
                {"email": "unknown@example.test"},
            )
            self.assertEqual(response.status_code, 302)
        response = self.client.post(
            reverse("admin_password_reset"),
            {"email": "unknown@example.test"},
        )
        self.assertEqual(response.status_code, 429)
        self.assertIn("Retry-After", response)
        throttle_rows = AdminLoginThrottle.objects.count()
        response = self.client.post(
            reverse("admin_password_reset"),
            {"email": "another-address@example.test"},
        )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(AdminLoginThrottle.objects.count(), throttle_rows)

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        DEFAULT_FROM_EMAIL="Cyber Shield <admin@localhost>",
    )
    def test_password_reset_email_limit_applies_across_ip_addresses(self):
        for last_octet in range(1, 6):
            response = self.client.post(
                reverse("admin_password_reset"),
                {"email": "owner@example.test"},
                REMOTE_ADDR=f"198.51.100.{last_octet}",
            )
            self.assertEqual(response.status_code, 302)
        throttle_rows = AdminLoginThrottle.objects.count()
        response = self.client.post(
            reverse("admin_password_reset"),
            {"email": "owner@example.test"},
            REMOTE_ADDR="198.51.100.10",
        )
        self.assertEqual(response.status_code, 429)
        self.assertEqual(AdminLoginThrottle.objects.count(), throttle_rows)

    @override_settings(PASSWORD_RESET_TIMEOUT=1)
    def test_expired_reset_token_is_rejected(self):
        uid = urlsafe_base64_encode(force_bytes(self.owner.pk))
        token = default_token_generator.make_token(self.owner)
        reset_url = reverse(
            "admin_password_reset_confirm",
            kwargs={"uidb64": uid, "token": token},
        )
        later = datetime.now() + timedelta(seconds=2)
        with patch.object(default_token_generator, "_now", return_value=later):
            response = self.client.get(reset_url)
        self.assertContains(response, "invalid, expired, or has already been used")

    def test_weak_password_is_rejected_by_server_side_validators(self):
        uid = urlsafe_base64_encode(force_bytes(self.owner.pk))
        token = default_token_generator.make_token(self.owner)
        reset_url = reverse(
            "admin_password_reset_confirm",
            kwargs={"uidb64": uid, "token": token},
        )
        confirm_url = self.client.get(reset_url)["Location"]
        response = self.client.post(
            confirm_url,
            {"new_password1": "weak", "new_password2": "weak"},
        )
        self.assertContains(response, "at least 12 characters")
