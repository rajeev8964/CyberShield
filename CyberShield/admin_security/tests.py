import json
from io import StringIO
from datetime import datetime, timedelta
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.auth.tokens import default_token_generator
from django.conf import settings
from django.core import mail
from django.core.mail import EmailMultiAlternatives
from django.core.management import CommandError
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlsafe_base64_encode
from django.utils.encoding import force_bytes
from django.core.management import call_command

from business.models import AdminActivity

from .email_backend import EmailDeliveryError, ResendEmailBackend
from .models import AdminLoginThrottle
from .views import email_delivery_state


class AdminAccountBootstrapTests(TestCase):
    def test_non_interactive_bootstrap_requires_admin_password_setting(self):
        with patch.dict("os.environ", {"CYBERSHIELD_ADMIN_PASSWORD": ""}):
            with patch(
                "admin_security.management.commands.create_admin_account.sys.stdin"
            ) as stdin:
                stdin.isatty.return_value = False
                with self.assertRaisesRegex(
                    CommandError, "CYBERSHIELD_ADMIN_PASSWORD is required"
                ):
                    call_command("create_admin_account", stdout=StringIO())

        self.assertFalse(get_user_model().objects.filter(is_staff=True).exists())


class OwnerPermissionCommandTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user(
            username="rriscrazy@gmail.com",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Mr#8964076171!",
            is_active=True,
            is_staff=True,
        )

    def test_owner_permission_command_dry_run_does_not_change_access(self):
        output = StringIO()
        call_command("grant_owner_permissions", stdout=output)
        self.assertIn("Dry run", output.getvalue())
        self.assertFalse(Group.objects.filter(name="Cyber Shield Founder & CEO").exists())
        self.assertEqual(list(self.owner.groups.all()), [])

    def test_owner_permission_command_grants_registered_business_access_idempotently(self):
        from django.contrib import admin

        call_command("grant_owner_permissions", "--apply", stdout=StringIO())
        call_command("grant_owner_permissions", "--apply", stdout=StringIO())
        self.owner.refresh_from_db()
        group = Group.objects.get(name="Cyber Shield Founder & CEO")
        self.assertEqual(self.owner.groups.filter(pk=group.pk).count(), 1)

        business_models = [
            model
            for model in admin.site._registry
            if model._meta.app_label == "business"
        ]
        self.assertTrue(business_models)
        for model in business_models:
            self.assertTrue(
                self.owner.has_perm(
                    f"business.view_{model._meta.model_name}"
                )
            )
            self.assertFalse(
                self.owner.has_perm(
                    f"business.delete_{model._meta.model_name}"
                )
            )
        self.assertTrue(self.owner.has_perm("business.change_client"))
        self.assertFalse(self.owner.has_perm("business.add_adminactivity"))
        self.assertFalse(self.owner.has_perm("business.change_adminactivity"))
        self.assertFalse(self.owner.is_superuser)

        client = Client()
        client.force_login(self.owner)
        response = client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Business")
        self.assertContains(response, "Clients")
        self.assertContains(response, "Projects")

    def test_owner_permission_command_refuses_identity_mismatch(self):
        self.owner.first_name = "Different"
        self.owner.save(update_fields=["first_name"])
        with self.assertRaises(CommandError):
            call_command("grant_owner_permissions", "--apply", stdout=StringIO())
        self.assertFalse(Group.objects.filter(name="Cyber Shield Founder & CEO").exists())

    def test_staff_without_business_permissions_cannot_access_business_modules(self):
        employee = get_user_model().objects.create_user(
            username="restricted-employee",
            email="employee@example.test",
            password="Secure-test-Employee-572!",
            is_active=True,
            is_staff=True,
        )
        client = Client()
        client.force_login(employee)

        admin_index = client.get("/admin/")
        self.assertEqual(admin_index.status_code, 200)
        self.assertNotContains(admin_index, "Business")
        self.assertNotContains(admin_index, "Clients")
        self.assertEqual(
            client.get(reverse("admin:business_client_changelist")).status_code,
            403,
        )


class AdminAuthenticationTests(TestCase):
    OWNER_TEST_PASSWORD = "Mr#8964076171!"

    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_superuser(
            username="rathorrajeev089@gmail.com",
            email="rathorrajeev089@gmail.com",
            password=cls.OWNER_TEST_PASSWORD,
        )

    def test_admin_index_redirects_unauthenticated_user_to_login(self):
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response["Location"])

    def test_default_admin_stylesheet_is_discoverable(self):
        from django.contrib.staticfiles import finders

        self.assertIsNotNone(finders.find("admin/css/base.css"))
        self.assertIsNone(finders.find("admin/cybershield_admin.css"))
        self.assertIsNone(finders.find("admin/cybershield_admin.js"))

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
            "text",
        )
        self.assertContains(login_page, "Username or email")
        self.assertContains(login_page, "Forgot password?")
        self.assertContains(login_page, "password-toggle")

    def test_admin_login_accepts_registered_email(self):
        response = self.client.post(
            "/admin/login/",
            {
                "username": self.owner.email,
                "password": self.OWNER_TEST_PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.client.session["_auth_user_id"])

    def test_admin_login_throttles_repeated_failures(self):
        for attempt in range(5):
            response = self.client.post(
                "/admin/login/",
                {
                    "username": self.owner.username,
                    "password": "Incorrect-password-999!",
                },
            )
            self.assertEqual(response.status_code, 200)
        throttled = self.client.post(
            "/admin/login/",
            {
                "username": self.owner.username,
                "password": "Incorrect-password-999!",
            },
        )
        self.assertContains(throttled, "Too many failed login attempts")

    def test_owner_session_persists_and_logout_clears_access(self):
        login = self.client.post(
            "/admin/login/",
            {"username": self.owner.username, "password": self.OWNER_TEST_PASSWORD},
        )
        self.assertEqual(login.status_code, 302)
        admin_index = self.client.get("/admin/")
        self.assertEqual(admin_index.status_code, 200)
        self.assertContains(admin_index, "Site administration")
        self.assertContains(admin_index, "Users")
        self.assertContains(admin_index, "Groups")

        logout = self.client.post("/admin/logout/")
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/admin/").status_code, 302)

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

    @patch("admin_security.management.commands.create_admin_account.sys.stdin.isatty", new=lambda: True)
    def test_requested_admin_setup_creates_active_staff_account_with_hashed_password(self):
        password = "Secure-Rajeev-Password-738!"
        with patch(
            "admin_security.management.commands.create_admin_account.getpass",
            side_effect=[password, password],
        ):
            call_command("create_admin_account", stdout=StringIO())

        account = get_user_model().objects.get(email="rriscrazy@gmail.com")
        self.assertEqual(account.username, "rriscrazy@gmail.com")
        self.assertEqual(account.get_full_name(), "Rajeev Rathour")
        self.assertTrue(account.is_active)
        self.assertTrue(account.is_staff)
        self.assertFalse(account.is_superuser)
        self.assertNotEqual(account.password, password)
        self.assertTrue(account.check_password(password))

    def test_admin_setup_does_not_promote_or_change_existing_account(self):
        existing = get_user_model().objects.create_user(
            username="rriscrazy@gmail.com",
            email="rriscrazy@gmail.com",
            password="Existing-Password-736!",
        )
        with self.assertRaises(CommandError):
            call_command("create_admin_account", stdout=StringIO())
        existing.refresh_from_db()
        self.assertFalse(existing.is_staff)
        self.assertFalse(existing.is_superuser)
        self.assertTrue(existing.check_password("Existing-Password-736!"))

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        EMAIL_HOST="smtp.cybershield.test",
        EMAIL_HOST_USER="test-sender",
        EMAIL_HOST_PASSWORD="test-only",
        EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
        EMAIL_SENDER_CONFIGURED=True,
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
            {"username": self.owner.username, "password": self.OWNER_TEST_PASSWORD},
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
                "new_password1": self.OWNER_TEST_PASSWORD,
                "new_password2": self.OWNER_TEST_PASSWORD,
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
                password=self.OWNER_TEST_PASSWORD,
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
        self.assertTrue(
            AdminActivity.objects.filter(
                user=self.owner.username,
                action="password_reset",
            ).exists()
        )

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        EMAIL_HOST="smtp.cybershield.test",
        EMAIL_HOST_USER="test-sender",
        EMAIL_HOST_PASSWORD="test-only",
        EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_password_reset_does_not_send_to_nonstaff_or_inactive_accounts(self):
        User = get_user_model()
        nonstaff = User.objects.create_user(
            username="ordinary@example.test",
            email="ordinary@example.test",
            password="Secure-Ordinary-Password-735!",
        )
        inactive_staff = User.objects.create_user(
            username="inactive@example.test",
            email="inactive@example.test",
            password="Secure-Inactive-Password-735!",
            is_staff=True,
            is_active=False,
        )

        for email in (nonstaff.email, inactive_staff.email, "unknown@example.test"):
            response = self.client.post(
                reverse("admin_password_reset"),
                {"email": email},
                secure=True,
            )
            self.assertRedirects(response, reverse("admin_password_reset_done"))
        self.assertEqual(len(mail.outbox), 0)
        self.assertFalse(
            User.objects.filter(email="unknown@example.test").exists()
        )

    def test_password_reset_confirm_rejects_nonstaff_user_tokens(self):
        User = get_user_model()
        nonstaff = User.objects.create_user(
            username="ordinary@example.test",
            email="ordinary@example.test",
            password="Secure-Ordinary-Password-735!",
        )
        inactive_staff = User.objects.create_user(
            username="inactive@example.test",
            email="inactive@example.test",
            password="Secure-Inactive-Password-735!",
            is_staff=True,
            is_active=False,
        )
        for account in (nonstaff, inactive_staff):
            uid = urlsafe_base64_encode(force_bytes(account.pk))
            token = default_token_generator.make_token(account)
            reset_url = reverse(
                "admin_password_reset_confirm",
                kwargs={"uidb64": uid, "token": token},
            )
            response = self.client.get(reset_url)
            self.assertContains(
                response,
                "invalid, expired, or has already been used",
            )

    def test_default_password_reset_timeout_is_fifteen_minutes(self):
        self.assertEqual(settings.PASSWORD_RESET_TIMEOUT, 900)

    @override_settings(
        EMAIL_BACKEND="transactional_provider.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_configured_transactional_backend_does_not_require_smtp_settings(self):
        self.assertEqual(email_delivery_state(), "configured")

    @override_settings(
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="test-resend-key",
        EMAIL_SENDER_CONFIGURED=False,
        DEFAULT_FROM_EMAIL="Cyber Shield <admin@localhost>",
    )
    def test_resend_requires_an_explicit_sender_address(self):
        self.assertEqual(email_delivery_state(), "pending")

    @override_settings(
        EMAIL_BACKEND="transactional_provider.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        EMAIL_CUSTOM_BACKEND_CONFIGURED=False,
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_unverified_transactional_backend_remains_pending(self):
        self.assertEqual(email_delivery_state(), "pending")

    @override_settings(
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="test-resend-key",
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_resend_backend_posts_branded_text_and_html_to_https_api(self):
        response = Mock(status=202)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        message = EmailMultiAlternatives(
            "Password reset",
            "Text reset link",
            settings.DEFAULT_FROM_EMAIL,
            ["owner@example.test"],
        )
        message.attach_alternative(
            "<a href='https://cybershield.test/admin/reset/token'>Reset</a>",
            "text/html",
        )

        with patch("admin_security.email_backend.build_opener", return_value=opener):
            sent = ResendEmailBackend().send_messages([message])

        self.assertEqual(sent, 1)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.resend.com/emails")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-resend-key")
        payload = json.loads(request.data)
        self.assertEqual(payload["to"], ["owner@example.test"])
        self.assertEqual(payload["text"], "Text reset link")
        self.assertIn("https://cybershield.test/admin/reset/token", payload["html"])

    @override_settings(
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="test-resend-key",
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_resend_failure_is_logged_without_response_body_or_credentials(self):
        opener = Mock()
        opener.open.side_effect = HTTPError(
            "https://api.resend.com/emails",
            503,
            "provider rejected reset-token",
            None,
            None,
        )
        message = EmailMultiAlternatives(
            "Password reset",
            "Contains reset-token",
            settings.DEFAULT_FROM_EMAIL,
            ["owner@example.test"],
        )
        with patch("admin_security.email_backend.build_opener", return_value=opener):
            with self.assertLogs("admin_security.email_backend", level="ERROR") as captured:
                with self.assertRaises(EmailDeliveryError):
                    ResendEmailBackend().send_messages([message])
        logs = "\n".join(captured.output)
        self.assertIn("HTTP 503", logs)
        self.assertNotIn("reset-token", logs)
        self.assertNotIn("test-resend-key", logs)

    @override_settings(
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="test-resend-key",
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_delivery_failure_does_not_confirm_account_or_email(self):
        opener = Mock()
        opener.open.side_effect = HTTPError(
            "https://api.resend.com/emails",
            503,
            "provider rejected reset-token",
            None,
            None,
        )
        with patch("admin_security.email_backend.build_opener", return_value=opener):
            failed_delivery = self.client.post(
                reverse("admin_password_reset"),
                {"email": self.owner.email},
            )
        unknown_address = self.client.post(
            reverse("admin_password_reset"),
            {"email": "unknown@example.test"},
        )
        self.assertRedirects(
            failed_delivery,
            reverse("admin_password_reset_done"),
        )
        self.assertRedirects(
            unknown_address,
            reverse("admin_password_reset_done"),
        )
        self.assertContains(
            self.client.get(reverse("admin_password_reset_done")),
            "does not confirm",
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
