import json
import re
from io import StringIO
from datetime import timedelta
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.conf import settings
from django.contrib import admin
from django.core import mail
from django.core.mail import EmailMultiAlternatives
from django.core.exceptions import ValidationError
from django.core.management import CommandError
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django_otp.plugins.otp_totp.models import TOTPDevice
from django.core.management import call_command
from django.core.exceptions import PermissionDenied

from business.models import AdminActivity

from .email_backend import EmailDeliveryError, ResendEmailBackend
from .models import (
    AdminLoginThrottle,
    AdminPasswordRecoveryChallenge,
    AdminPasswordResetGrant,
    AdminRecoveryEmail,
)
from .models import SecurityPolicy
from .security_forms import SecurityPolicyForm
from .validators import PasswordComplexityValidator
from .email_status import email_delivery_state


class AdminAccountBootstrapTests(TestCase):
    def test_account_commands_refuse_to_create_a_missing_founder(self):
        for command in ("create_admin_account", "create_owner"):
            with self.subTest(command=command), self.assertRaises(CommandError):
                call_command(command, "--apply", stdout=StringIO())
        self.assertFalse(get_user_model().objects.filter(is_staff=True).exists())
        self.assertFalse(get_user_model().objects.filter(is_superuser=True).exists())


class OwnerPermissionCommandTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user(
            username="rriscrazy@gmail.com",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Test-Only-Owner-Password-684!",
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
        self.assertContains(admin_index, "Dashboard access is limited")
        self.assertNotContains(
            admin_index,
            "You don't have permission to view or edit anything.",
        )
        self.assertNotContains(admin_index, "Clients")
        self.assertEqual(
            client.get(reverse("admin:business_client_changelist")).status_code,
            403,
        )

    def test_dashboard_hides_finance_data_without_finance_permissions(self):
        employee = get_user_model().objects.create_user(
            username="dashboard-read-only",
            email="dashboard-read-only@example.test",
            password="Secure-test-Employee-572!",
            is_active=True,
            is_staff=True,
        )
        employee.user_permissions.add(
            *Permission.objects.filter(
                content_type__app_label="business",
                codename__in=("view_client", "view_enquiry", "view_project"),
            )
        )
        client = Client()
        client.force_login(employee)

        response = client.get("/admin/")

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Total clients")
        self.assertNotContains(response, "Total revenue")
        self.assertNotContains(response, "Revenue &amp; expenses")
        self.assertNotContains(response, "Invoices &amp; quotes")
        self.assertNotIn("total_revenue", response.context["counts"])
        self.assertEqual(response.context["recent_payments"], [])

    def test_staff_without_superuser_cannot_manage_users_or_roles(self):
        employee = get_user_model().objects.create_user(
            username="role-restricted-employee",
            email="role-restricted@example.test",
            password="Secure-test-Employee-572!",
            is_active=True,
            is_staff=True,
        )
        client = Client()
        client.force_login(employee)
        self.assertEqual(
            client.get(reverse("admin:auth_user_changelist")).status_code,
            403,
        )
        self.assertEqual(
            client.get(reverse("admin:auth_group_changelist")).status_code,
            403,
        )


class FounderSuperuserProvisioningTests(TestCase):
    def setUp(self):
        self.owner = get_user_model().objects.create_user(
            username="rriscrazy@gmail",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Existing-Owner-Password-762!",
            is_active=False,
            is_staff=False,
            is_superuser=False,
        )

    def test_dry_run_verifies_identity_without_changing_account(self):
        output = StringIO()
        call_command("promote_founder_superuser", stdout=output)
        self.owner.refresh_from_db()
        self.assertIn("Dry run", output.getvalue())
        self.assertIn("rriscrazy@gmail (rriscrazy@gmail.com)", output.getvalue())
        self.assertFalse(self.owner.is_active)
        self.assertFalse(self.owner.is_staff)
        self.assertFalse(self.owner.is_superuser)
        self.assertTrue(self.owner.check_password("Existing-Owner-Password-762!"))
        self.assertFalse(SecurityPolicy.objects.exists())

    def test_apply_promotes_only_verified_account_and_preserves_password(self):
        call_command(
            "promote_founder_superuser",
            "--apply",
            stdout=StringIO(),
        )
        call_command(
            "promote_founder_superuser",
            "--apply",
            stdout=StringIO(),
        )
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.is_active)
        self.assertTrue(self.owner.is_staff)
        self.assertTrue(self.owner.is_superuser)
        self.assertTrue(self.owner.check_password("Existing-Owner-Password-762!"))
        self.assertEqual(
            AdminActivity.objects.filter(
                user=self.owner.username,
                action="superuser_granted",
                object_id=str(self.owner.pk),
            ).count(),
            1,
        )

    def test_identity_mismatch_never_changes_privileges(self):
        self.owner.first_name = "Different"
        self.owner.save(update_fields=["first_name"])
        with self.assertRaises(CommandError):
            call_command("promote_founder_superuser", "--apply", stdout=StringIO())
        self.owner.refresh_from_db()
        self.assertFalse(self.owner.is_active)
        self.assertFalse(self.owner.is_staff)
        self.assertFalse(self.owner.is_superuser)

    def test_duplicate_founder_emails_are_rejected(self):
        get_user_model().objects.create_user(
            username="duplicate-founder-login",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Unrelated-Password-491!",
        )
        with self.assertRaisesRegex(CommandError, "Exactly one account"):
            call_command("promote_founder_superuser", "--apply", stdout=StringIO())
        self.owner.refresh_from_db()
        self.assertFalse(self.owner.is_superuser)


@override_settings(
    DEBUG=True,
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
    EMAIL_SENDER_CONFIGURED=True,
    DEFAULT_FROM_EMAIL="onboarding@resend.dev",
    ADMIN_RECOVERY_EMAIL="recovery@example.test",
    RESEND_TEST_RECIPIENT="recovery@example.test",
    ADMIN_RECOVERY_USERNAME="rrisrazy@gmail.com",
    OTP_HASH_SECRET="Test-Only-Recovery-Secret-684!A7b2C5d9F0g3H6j",
    OTP_EXPIRY_SECONDS=300,
    OTP_RESEND_COOLDOWN_SECONDS=60,
    OTP_MAX_ATTEMPTS=5,
    PASSWORD_RESET_TOKEN_EXPIRY_SECONDS=300,
    ALLOWED_HOSTS=["cybershield.test", "testserver"],
)
class AdminOtpPasswordRecoveryTests(TestCase):
    CURRENT_PASSWORD = "Existing-Recovery-Password-673!"
    NEW_PASSWORD = "Strong-Recovery-Password-842!"

    def setUp(self):
        self.owner = get_user_model().objects.create_superuser(
            username="rrisrazy@gmail.com",
            email="recovery@example.test",
            first_name="Rajeev",
            last_name="Rathour",
            password=self.CURRENT_PASSWORD,
        )

    @staticmethod
    def code_payload(code):
        return {f"digit{index}": digit for index, digit in enumerate(code, start=1)}

    def send_code(self, **extra):
        response = self.client.post(
            reverse("admin_password_recovery_send_otp"),
            extra,
        )
        self.assertEqual(response.status_code, 302)
        return response

    def current_challenge(self):
        return AdminPasswordRecoveryChallenge.objects.get(
            pk=self.client.session["admin_password_recovery_challenge"]
        )

    def email_code(self, email_index=0):
        match = re.search(
            r"Your verification code is: (\d{6})",
            mail.outbox[email_index].body,
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def verify_code(self, code, **extra):
        return self.client.post(
            reverse("admin_password_recovery_verify_otp"),
            self.code_payload(code),
            **extra,
        )

    def test_initial_page_masks_the_configured_recovery_address(self):
        response = self.client.get(reverse("admin_password_recovery"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Forgot Password")
        self.assertContains(response, "re***@example.test")
        self.assertNotContains(response, self.owner.email)
        self.assertContains(response, "Send OTP")
        self.assertContains(response, "password_recovery.js")

    def test_initial_page_disables_recovery_when_provider_configuration_is_missing(self):
        with override_settings(
            DEBUG=False,
            EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
            RESEND_API_KEY="",
        ):
            with self.assertLogs(
                "admin_security.recovery_views", level="WARNING"
            ) as captured:
                response = self.client.get(reverse("admin_password_recovery"))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "Send OTP")
        self.assertContains(response, "email provider configuration needs attention")
        log_output = "\n".join(captured.output)
        self.assertIn("resend_api_key_missing_or_invalid", log_output)
        self.assertNotIn(settings.ADMIN_RECOVERY_EMAIL, log_output)

    def test_short_otp_hash_secret_is_logged_as_a_sanitized_readiness_failure(self):
        with override_settings(OTP_HASH_SECRET="short"):
            with self.assertLogs(
                "admin_security.recovery_views", level="WARNING"
            ) as captured:
                response = self.client.get(reverse("admin_password_recovery"))

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "otp_hash_secret_missing_or_invalid",
            "\n".join(captured.output),
        )

    def test_low_diversity_otp_hash_secret_is_rejected(self):
        with override_settings(OTP_HASH_SECRET="A" * 64):
            response = self.client.get(reverse("admin_password_recovery"))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "Send OTP")

    def test_initial_page_disables_recovery_when_no_authorized_admin_matches(self):
        with override_settings(ADMIN_RECOVERY_USERNAME="other-admin"):
            response = self.client.get(reverse("admin_password_recovery"))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "Send OTP")
        self.assertContains(response, "authorized admin account")

    def test_canonical_username_alias_resolves_unique_authorized_email_account(self):
        with override_settings(
            ADMIN_RECOVERY_USERNAME=settings.ADMIN_RECOVERY_EMAIL
        ):
            response = self.client.get(reverse("admin_password_recovery"))

        self.assertContains(response, "Send OTP")
        self.send_code()
        self.assertEqual(mail.outbox[0].to, [settings.ADMIN_RECOVERY_EMAIL])

    def test_duplicate_accounts_for_recovery_email_are_rejected(self):
        get_user_model().objects.create_superuser(
            username="duplicate-recovery-admin",
            email=settings.ADMIN_RECOVERY_EMAIL,
            password="Duplicate-Admin-Password-684!",
        )
        with override_settings(
            ADMIN_RECOVERY_USERNAME=settings.ADMIN_RECOVERY_EMAIL
        ):
            response = self.client.get(reverse("admin_password_recovery"))

        self.assertNotContains(response, "Send OTP")
        self.assertContains(response, "authorized admin account")

    def test_admin_without_configured_recovery_email_is_rejected(self):
        self.owner.email = "different-address@example.test"
        self.owner.save(update_fields=["email"])
        with override_settings(
            ADMIN_RECOVERY_USERNAME=settings.ADMIN_RECOVERY_EMAIL
        ):
            response = self.client.get(reverse("admin_password_recovery"))

        self.assertNotContains(response, "Send OTP")
        self.assertContains(response, "authorized admin account")

    def test_otp_email_is_branded_and_code_is_only_stored_as_keyed_hash(self):
        self.send_code()
        challenge = self.current_challenge()
        code = self.email_code()

        self.assertEqual(mail.outbox[0].to, [settings.ADMIN_RECOVERY_EMAIL])
        self.assertEqual(
            mail.outbox[0].subject,
            "Cyber Shield \u2013 Admin Password Recovery OTP",
        )
        self.assertIn("valid for 5 minutes", mail.outbox[0].body)
        self.assertIn("Do not share this code", mail.outbox[0].body)
        self.assertIn("Cyber Shield Security Team", mail.outbox[0].body)
        self.assertEqual(mail.outbox[0].alternatives[0][1], "text/html")
        self.assertNotEqual(challenge.code_hash, code)
        self.assertNotIn(code.encode(), self.client.get(
            reverse("admin_password_recovery")
        ).content)

    def test_resend_cooldown_prevents_duplicate_email(self):
        self.send_code()
        challenge = self.current_challenge()
        self.send_code()

        challenge.refresh_from_db()
        self.assertEqual(len(mail.outbox), 1)
        self.assertIsNone(challenge.consumed_at)
        self.assertContains(
            self.client.get(reverse("admin_password_recovery")),
            "Please wait for the resend countdown",
        )
        self.assertContains(
            self.client.get(reverse("admin_password_recovery")),
            "Verify Your Identity",
        )

    def test_new_code_invalidates_previous_otp(self):
        self.send_code()
        first_code = self.email_code(0)
        first_challenge = self.current_challenge()
        first_challenge.resend_after_at = timezone.now() - timedelta(seconds=1)
        first_challenge.save(update_fields=["resend_after_at"])

        self.send_code()
        second_code = self.email_code(1)
        first_challenge.refresh_from_db()
        self.assertIsNotNone(first_challenge.consumed_at)
        self.assertEqual(first_challenge.code_hash, "")

        invalid = self.verify_code(first_code)
        self.assertEqual(invalid.status_code, 302)
        self.assertEqual(mail.outbox[1].to, [settings.ADMIN_RECOVERY_EMAIL])
        second_challenge = self.current_challenge()
        self.assertEqual(second_challenge.attempts, 1)
        self.assertNotEqual(first_code, second_code)

    def test_incorrect_otp_attempts_are_limited_and_expire_challenge(self):
        self.send_code()
        challenge = self.current_challenge()
        code = self.email_code()
        incorrect = "000000" if code != "000000" else "999999"
        for _ in range(settings.OTP_MAX_ATTEMPTS):
            self.assertEqual(self.verify_code(incorrect).status_code, 302)

        challenge.refresh_from_db()
        self.assertEqual(challenge.attempts, settings.OTP_MAX_ATTEMPTS)
        self.assertIsNotNone(challenge.consumed_at)
        self.assertEqual(challenge.code_hash, "")
        self.assertFalse(AdminPasswordResetGrant.objects.exists())

    def test_expired_otp_is_rejected(self):
        self.send_code()
        challenge = self.current_challenge()
        code = self.email_code()
        challenge.expires_at = timezone.now() - timedelta(seconds=1)
        challenge.save(update_fields=["expires_at"])

        self.assertEqual(self.verify_code(code).status_code, 302)
        challenge.refresh_from_db()
        self.assertIsNotNone(challenge.consumed_at)
        self.assertFalse(AdminPasswordResetGrant.objects.exists())

    def test_successful_otp_reset_updates_password_and_invalidates_sessions(self):
        existing_session = Client()
        existing_session.force_login(self.owner)
        self.send_code()
        code = self.email_code()
        challenge = self.current_challenge()
        self.assertEqual(self.verify_code(code).status_code, 302)
        challenge.refresh_from_db()
        self.assertIsNotNone(challenge.verified_at)
        self.assertEqual(challenge.code_hash, "")
        recovery_email = AdminRecoveryEmail.objects.get(user=self.owner)
        self.assertTrue(recovery_email.is_verified_for(self.owner))
        self.assertTrue(AdminPasswordResetGrant.objects.filter(
            challenge=challenge
        ).exists())

        replay = self.verify_code(code)
        self.assertEqual(replay.status_code, 302)
        self.assertContains(
            self.client.get(reverse("admin_password_recovery")),
            "Create New Password",
        )
        response = self.client.post(
            reverse("admin_password_recovery_set_password"),
            {
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertRedirects(
            response,
            reverse("admin_password_recovery_complete"),
            fetch_redirect_response=False,
        )
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password(self.NEW_PASSWORD))
        self.assertEqual(existing_session.get("/admin/").status_code, 302)
        self.assertFalse(
            self.client.login(
                username=self.owner.username,
                password=self.CURRENT_PASSWORD,
            )
        )
        self.assertTrue(
            self.client.login(
                username=self.owner.username,
                password=self.NEW_PASSWORD,
            )
        )
        self.assertTrue(
            AdminActivity.objects.filter(
                user=self.owner.username,
                action="password_reset_by_otp",
            ).exists()
        )
        self.assertEqual(len(mail.outbox), 2)
        self.assertEqual(mail.outbox[1].to, [settings.ADMIN_RECOVERY_EMAIL])
        self.assertIn("password updated", mail.outbox[1].subject.lower())
        self.assertNotIn(self.NEW_PASSWORD, mail.outbox[1].body)

    def test_weak_and_mismatched_passwords_do_not_consume_reset_grant(self):
        self.send_code()
        self.assertEqual(self.verify_code(self.email_code()).status_code, 302)

        weak = self.client.post(
            reverse("admin_password_recovery_set_password"),
            {"new_password1": "Weak-123!", "new_password2": "Weak-123!"},
        )
        self.assertContains(weak, "at least 12 characters")
        self.assertTrue(
            AdminPasswordResetGrant.objects.filter(consumed_at__isnull=True).exists()
        )

        mismatch = self.client.post(
            reverse("admin_password_recovery_set_password"),
            {
                "new_password1": self.NEW_PASSWORD,
                "new_password2": "Different-Recovery-Password-842!",
            },
        )
        self.assertTrue(mismatch.context["form"].has_error("new_password2"))
        self.assertTrue(
            AdminPasswordResetGrant.objects.filter(consumed_at__isnull=True).exists()
        )

    def test_reset_grant_expiry_and_replay_are_rejected(self):
        self.send_code()
        self.assertEqual(self.verify_code(self.email_code()).status_code, 302)
        grant = AdminPasswordResetGrant.objects.get()
        grant.expires_at = timezone.now() - timedelta(seconds=1)
        grant.save(update_fields=["expires_at"])
        expired = self.client.post(
            reverse("admin_password_recovery_set_password"),
            {
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertEqual(expired.status_code, 302)
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password(self.CURRENT_PASSWORD))

    def test_recovery_visits_clean_expired_challenges_and_grants(self):
        self.send_code()
        challenge = self.current_challenge()
        challenge.expires_at = timezone.now() - timedelta(seconds=1)
        challenge.save(update_fields=["expires_at"])
        self.client.get(reverse("admin_password_recovery"))
        challenge.refresh_from_db()
        self.assertIsNotNone(challenge.consumed_at)
        self.assertEqual(challenge.code_hash, "")

        challenge.consumed_at = timezone.now() - timedelta(days=8)
        challenge.save(update_fields=["consumed_at"])
        self.client.get(reverse("admin_password_recovery"))
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())

        self.send_code()
        self.assertEqual(self.verify_code(self.email_code(1)).status_code, 302)
        grant = AdminPasswordResetGrant.objects.get()
        grant.expires_at = timezone.now() - timedelta(days=8)
        grant.save(update_fields=["expires_at"])
        self.client.get(reverse("admin_password_recovery"))
        self.assertFalse(AdminPasswordResetGrant.objects.exists())
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())

    def test_recovery_is_limited_to_configured_active_superuser(self):
        with override_settings(ADMIN_RECOVERY_USERNAME="other-admin"):
            response = self.client.post(
                reverse("admin_password_recovery_send_otp")
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(mail.outbox, [])
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())

    def test_staff_account_without_superuser_status_cannot_recover(self):
        User = get_user_model()
        self.owner.delete()
        User.objects.create_user(
            username="ordinary@example.test",
            email="ordinary@example.test",
            password="Secure-Ordinary-Password-491!",
            is_active=True,
            is_staff=True,
        )
        with override_settings(ADMIN_RECOVERY_USERNAME="ordinary@example.test"):
            response = self.client.post(
                reverse("admin_password_recovery_send_otp")
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(mail.outbox, [])
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())

    def test_send_throttle_persists_for_account_across_ip_addresses(self):
        url = reverse("admin_password_recovery_send_otp")
        for last_octet in range(1, 6):
            self.assertEqual(
                self.client.post(
                    url,
                    REMOTE_ADDR=f"198.51.100.{last_octet}",
                ).status_code,
                302,
            )
        challenges = AdminPasswordRecoveryChallenge.objects.count()
        self.assertEqual(
            self.client.post(
                url,
                REMOTE_ADDR="198.51.100.10",
            ).status_code,
            302,
        )
        self.assertEqual(AdminPasswordRecoveryChallenge.objects.count(), challenges)
        self.assertTrue(
            AdminLoginThrottle.objects.filter(locked_until__gt=timezone.now()).exists()
        )

    def test_missing_hash_secret_fails_closed_without_sending(self):
        with override_settings(OTP_HASH_SECRET=""):
            response = self.client.post(
                reverse("admin_password_recovery_send_otp")
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(mail.outbox, [])
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())

    def test_resend_test_command_refuses_to_send_without_api_key(self):
        with override_settings(
            EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
            RESEND_API_KEY="",
        ):
            with self.assertRaisesRegex(CommandError, "RESEND_API_KEY"):
                call_command(
                    "send_resend_test_email",
                    "--to",
                    "rathorrajeev089@gmail.com",
                    stdout=StringIO(),
                )
        self.assertEqual(mail.outbox, [])

    def test_resend_accepted_message_id_is_saved_on_recovery_challenge(self):
        response = Mock(status=202)
        response.read.return_value = b'{"id":"resend-message-7f28"}'
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        with override_settings(
            EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
            RESEND_API_KEY="test-resend-key",
            EMAIL_SENDER_CONFIGURED=True,
            DEFAULT_FROM_EMAIL="Cyber Shield Security <onboarding@resend.dev>",
        ):
            with patch(
                "admin_security.email_backend.build_opener",
                return_value=opener,
            ):
                self.send_code()

        self.assertEqual(
            self.current_challenge().provider_message_id,
            "resend-message-7f28",
        )

    def test_email_failure_does_not_leave_usable_code_or_claim_success(self):
        with patch(
            "admin_security.recovery_views.EmailMultiAlternatives.send",
            side_effect=EmailDeliveryError(
                "provider failure",
                status_code=422,
            ),
        ):
            response = self.client.post(
                reverse("admin_password_recovery_send_otp")
            )
        self.assertEqual(response.status_code, 302)
        challenge = AdminPasswordRecoveryChallenge.objects.get()
        self.assertIsNotNone(challenge.consumed_at)
        self.assertEqual(challenge.code_hash, "")
        self.assertEqual(mail.outbox, [])
        page = self.client.get(reverse("admin_password_recovery"))
        self.assertContains(page, "verified Resend test recipient")

    def test_password_recovery_requires_csrf(self):
        client = Client(enforce_csrf_checks=True)
        response = client.post(reverse("admin_password_recovery_send_otp"))
        self.assertEqual(response.status_code, 403)

    def test_console_backend_is_not_accepted_for_otp_delivery(self):
        with override_settings(
            EMAIL_BACKEND="django.core.mail.backends.console.EmailBackend",
            DEBUG=True,
            EMAIL_SENDER_CONFIGURED=True,
            DEFAULT_FROM_EMAIL="onboarding@resend.dev",
        ):
            response = self.client.post(
                reverse("admin_password_recovery_send_otp")
            )
        self.assertRedirects(response, reverse("admin_password_recovery"))
        self.assertEqual(mail.outbox, [])
        self.assertFalse(AdminPasswordRecoveryChallenge.objects.exists())


class AdminAuthenticationTests(TestCase):
    OWNER_TEST_PASSWORD = "Test-Only-Owner-Password-684!"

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

    def test_login_route_and_otp_recovery_are_available(self):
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

    def test_login_policy_controls_failure_threshold_and_audit_events(self):
        policy = SecurityPolicy.current()
        policy.max_failed_login_attempts = 3
        policy.login_lockout_minutes = 20
        policy.save()

        for _ in range(3):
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
        self.assertGreaterEqual(
            AdminLoginThrottle.objects.filter(locked_until__isnull=False).count(),
            1,
        )
        self.assertEqual(
            AdminActivity.objects.filter(
                action="login_failed",
                object_type="admin.login",
            ).count(),
            4,
        )

    def test_password_only_login_ignores_retired_authenticator_enrollments(self):
        TOTPDevice.objects.create(
            user=self.owner,
            name="Test authenticator",
            confirmed=True,
        )
        login_page = self.client.get("/admin/login/")
        self.assertNotContains(login_page, "Authenticator code")
        self.assertNotContains(login_page, "otp_token")
        response = self.client.post(
            "/admin/login/",
            {
                "username": self.owner.username,
                "password": self.OWNER_TEST_PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("_auth_user_id", self.client.session)
        self.assertTrue(
            AdminActivity.objects.filter(
                user=self.owner.username,
                action="login_success",
            ).exists()
        )

    def test_legacy_dashboard_root_redirects_to_single_admin_entry(self):
        self.client.force_login(self.owner)
        for path in ("/admin/dashboard", "/admin/dashboard/"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302)
            self.assertEqual(response["Location"], reverse("admin:index"))
        self.assertEqual(self.client.get("/admin/dashboard/mfa/").status_code, 404)

    def test_last_active_superuser_cannot_be_demoted_or_deleted(self):
        user_admin = admin.site._registry[get_user_model()]
        request = RequestFactory().post("/admin/auth/user/")
        request.user = self.owner

        demoted = get_user_model().objects.get(pk=self.owner.pk)
        demoted.is_active = False
        demoted.is_superuser = False
        with self.assertRaises(PermissionDenied):
            user_admin.save_model(request, demoted, None, change=True)

        owner = get_user_model().objects.get(pk=self.owner.pk)
        with self.assertRaises(PermissionDenied):
            user_admin.delete_model(request, owner)
        owner.refresh_from_db()
        self.assertTrue(owner.is_active)
        self.assertTrue(owner.is_superuser)

    def test_audit_records_are_not_editable_or_deletable(self):
        activity_admin = admin.site._registry[AdminActivity]
        request = RequestFactory().get("/admin/business/adminactivity/")
        request.user = self.owner
        event = AdminActivity.objects.create(
            user=self.owner.username,
            action="test",
            object_type="auth.user",
            object_id=str(self.owner.pk),
        )
        self.assertFalse(activity_admin.has_change_permission(request, event))
        self.assertFalse(activity_admin.has_delete_permission(request, event))

    def test_totp_revocation_dry_run_and_apply_preserve_account_and_policy(self):
        device = TOTPDevice.objects.create(
            user=self.owner,
            name="Obsolete authenticator",
            confirmed=True,
        )
        password_hash = self.owner.password
        policy = SecurityPolicy.current()
        policy.session_timeout_minutes = 45
        policy.save()

        dry_run = StringIO()
        call_command("revoke_totp_devices", stdout=dry_run)
        self.assertIn("Dry run", dry_run.getvalue())
        self.assertTrue(TOTPDevice.objects.filter(pk=device.pk).exists())

        call_command("revoke_totp_devices", "--apply", stdout=StringIO())

        self.assertFalse(TOTPDevice.objects.filter(pk=device.pk).exists())
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.is_active)
        self.assertTrue(self.owner.is_superuser)
        self.assertEqual(self.owner.password, password_hash)
        policy.refresh_from_db()
        self.assertEqual(policy.session_timeout_minutes, 45)
        self.assertTrue(
            AdminActivity.objects.filter(action="totp_devices_revoked").exists()
        )

    def test_security_policy_view_is_superuser_only_and_enforces_minima(self):
        self.assertNotIn("mfa_required", SecurityPolicyForm().fields)
        restricted = get_user_model().objects.create_user(
            username="policy-restricted",
            email="policy-restricted@example.test",
            password="Secure-test-Restricted-991!",
            is_staff=True,
        )
        self.client.force_login(restricted)
        url = reverse("dashboard:security-policy")
        self.assertEqual(self.client.get(url).status_code, 403)

        self.client.force_login(self.owner)
        response = self.client.post(
            url,
            {
                "password_min_length": 11,
                "max_failed_login_attempts": 2,
                "login_lockout_minutes": 4,
                "session_timeout_minutes": 4,
            },
        )
        self.assertEqual(response.status_code, 200)
        policy = SecurityPolicy.current()
        self.assertEqual(policy.password_min_length, 12)

        response = self.client.post(
            url,
            {
                "password_min_length": 14,
                "max_failed_login_attempts": 4,
                "login_lockout_minutes": 20,
                "session_timeout_minutes": 25,
            },
        )
        self.assertEqual(response.status_code, 302)
        policy.refresh_from_db()
        self.assertEqual(policy.password_min_length, 14)
        self.assertEqual(policy.max_failed_login_attempts, 4)
        self.assertEqual(policy.login_lockout_minutes, 20)
        self.assertEqual(policy.session_timeout_minutes, 25)
        self.assertEqual(policy.updated_by, self.owner)
        self.assertTrue(
            AdminActivity.objects.filter(action="security_policy_changed").exists()
        )
        self.client.get("/admin/")
        self.assertAlmostEqual(
            self.client.session.get_expiry_age(),
            25 * 60,
            delta=2,
        )
        with self.assertRaises(ValidationError):
            PasswordComplexityValidator().validate("Short1!")

    def test_owner_session_persists_and_logout_clears_access(self):
        login = self.client.post(
            "/admin/login/",
            {"username": self.owner.username, "password": self.OWNER_TEST_PASSWORD},
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login["Location"], reverse("admin:index"))
        admin_index = self.client.get("/admin/")
        self.assertEqual(admin_index.status_code, 200)
        self.assertContains(admin_index, "Cyber Shield Control Center")
        self.assertContains(admin_index, "Total clients")
        self.assertContains(admin_index, "FOUNDER CONTROL CENTER")
        self.assertContains(admin_index, "User accounts")
        self.assertContains(admin_index, "Permission groups")

        logout = self.client.post("/admin/logout/")
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(self.client.get("/admin/").status_code, 302)

    def test_owner_setup_alias_preserves_verified_founder_account(self):
        self.owner.delete()
        owner = get_user_model().objects.create_user(
            username="rriscrazy@gmail.com",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Existing-Owner-Password-481!",
        )
        call_command("create_owner", stdout=StringIO())
        owner.refresh_from_db()
        self.assertFalse(owner.is_staff)
        self.assertFalse(owner.is_superuser)

        call_command("create_owner", "--apply", stdout=StringIO())
        owner.refresh_from_db()
        self.assertTrue(owner.is_active)
        self.assertTrue(owner.is_staff)
        self.assertTrue(owner.is_superuser)
        self.assertTrue(owner.check_password("Existing-Owner-Password-481!"))
        self.assertEqual(get_user_model().objects.count(), 1)

    def test_admin_setup_dry_run_and_apply_preserve_existing_account(self):
        existing = get_user_model().objects.create_user(
            username="rriscrazy@gmail.com",
            email="rriscrazy@gmail.com",
            first_name="Rajeev",
            last_name="Rathour",
            password="Existing-Password-736!",
        )
        output = StringIO()
        call_command("create_admin_account", stdout=output)
        self.assertIn("Dry run", output.getvalue())
        existing.refresh_from_db()
        self.assertFalse(existing.is_staff)
        self.assertFalse(existing.is_superuser)
        self.assertTrue(existing.check_password("Existing-Password-736!"))

        call_command("create_admin_account", "--apply", stdout=StringIO())
        existing.refresh_from_db()
        self.assertTrue(existing.is_active)
        self.assertTrue(existing.is_staff)
        self.assertTrue(existing.is_superuser)
        self.assertTrue(existing.check_password("Existing-Password-736!"))

    def test_admin_setup_refuses_to_create_a_missing_founder_account(self):
        with self.assertRaises(CommandError):
            call_command("create_admin_account", "--apply", stdout=StringIO())
        self.assertFalse(
            get_user_model().objects.filter(username="rriscrazy@gmail.com").exists()
        )

    def test_legacy_password_reset_link_routes_are_removed(self):
        with self.assertRaises(NoReverseMatch):
            reverse("admin_password_reset")
        response = self.client.get("/admin/reset/1/legacy-token/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response["Location"])
        self.client.force_login(self.owner)
        self.assertEqual(
            self.client.get("/admin/reset/1/legacy-token/").status_code,
            404,
        )

    def test_legacy_link_verification_does_not_count_as_otp_verification(self):
        recovery_email = AdminRecoveryEmail.objects.create(
            user=self.owner,
            email=self.owner.email,
            verified_at=timezone.now(),
        )
        self.assertFalse(recovery_email.is_verified_for(self.owner))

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
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="test-resend-key",
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <onboarding@resend.dev>",
        ADMIN_RECOVERY_EMAIL="owner@example.test",
        RESEND_TEST_RECIPIENT="",
    )
    def test_resend_test_sender_requires_explicit_recipient_authorization(self):
        self.assertEqual(email_delivery_state(), "pending")

        with override_settings(RESEND_TEST_RECIPIENT="owner@example.test"):
            self.assertEqual(email_delivery_state(), "configured")

        with override_settings(RESEND_TEST_RECIPIENT="other@example.test"):
            self.assertEqual(email_delivery_state(), "pending")

    @override_settings(
        EMAIL_BACKEND="admin_security.email_backend.ResendEmailBackend",
        RESEND_API_KEY="invalid key with whitespace",
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_resend_api_key_must_be_safe_for_authorization_header(self):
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
    def test_resend_backend_posts_text_and_html_to_https_api(self):
        response = Mock(status=202)
        response.read.return_value = b'{"id":"resend-message-7f28"}'
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        opener = Mock()
        opener.open.return_value = response
        message = EmailMultiAlternatives(
            "Admin recovery OTP",
            "Your verification code is: 123456",
            settings.DEFAULT_FROM_EMAIL,
            ["owner@example.test"],
        )
        message.attach_alternative(
            "<strong>123456</strong>",
            "text/html",
        )

        with patch("admin_security.email_backend.build_opener", return_value=opener):
            sent = ResendEmailBackend().send_messages([message])

        self.assertEqual(sent, 1)
        self.assertEqual(message.provider_message_id, "resend-message-7f28")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.resend.com/emails")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-resend-key")
        payload = json.loads(request.data)
        self.assertEqual(payload["to"], ["owner@example.test"])
        self.assertEqual(payload["text"], "Your verification code is: 123456")
        self.assertIn("123456", payload["html"])
        self.assertNotIn("reset/", payload["html"])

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
            "provider rejected sensitive-content",
            None,
            None,
        )
        message = EmailMultiAlternatives(
            "Admin recovery OTP",
            "Contains sensitive-content",
            settings.DEFAULT_FROM_EMAIL,
            ["owner@example.test"],
        )
        with patch("admin_security.email_backend.build_opener", return_value=opener):
            with self.assertLogs("admin_security.email_backend", level="ERROR") as captured:
                with self.assertRaises(EmailDeliveryError) as error:
                    ResendEmailBackend().send_messages([message])
        self.assertEqual(error.exception.status_code, 503)
        logs = "\n".join(captured.output)
        self.assertIn("HTTP 503", logs)
        self.assertNotIn("sensitive-content", logs)
        self.assertNotIn("test-resend-key", logs)

@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
    EMAIL_SENDER_CONFIGURED=True,
    DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    ADMIN_RECOVERY_EMAIL="recovery-contact@example.test",
    ADMIN_RECOVERY_USERNAME="founder-password@example.test",
)
class AdminPasswordChangeTests(TestCase):
    CURRENT_PASSWORD = "Existing-Admin-Password-684!"
    NEW_PASSWORD = "Brighter-Admin-Password-294!"

    def setUp(self):
        self.owner = get_user_model().objects.create_superuser(
            username="founder-password@example.test",
            email="founder-password@example.test",
            password=self.CURRENT_PASSWORD,
        )
        AdminRecoveryEmail.objects.create(
            user=self.owner,
            email=settings.ADMIN_RECOVERY_EMAIL,
            otp_verified_at=timezone.now(),
        )

    def test_password_change_form_is_staff_only_and_has_secure_controls(self):
        url = reverse("admin_password_change")
        denied = self.client.get(url)
        self.assertEqual(denied.status_code, 302)
        self.assertIn("/admin/login/", denied["Location"])

        self.client.force_login(self.owner)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        for field_label in (
            "Current password",
            "New password",
            "Confirm new password",
        ):
            self.assertContains(response, field_label)
        self.assertContains(response, "data-password-change-form")
        self.assertContains(response, "data-password-toggle")
        self.assertContains(response, "password_change.js")
        self.assertContains(response, "Recovery email")

    def test_password_change_validates_current_password_match_and_minimum(self):
        self.client.force_login(self.owner)
        url = reverse("admin_password_change")

        wrong_current = self.client.post(
            url,
            {
                "old_password": "Incorrect-Current-Password!",
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertEqual(wrong_current.status_code, 200)
        self.assertTrue(
            get_user_model().objects.get(pk=self.owner.pk).check_password(
                self.CURRENT_PASSWORD
            )
        )

        mismatch = self.client.post(
            url,
            {
                "old_password": self.CURRENT_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": "Different-Password-736!",
            },
        )
        self.assertTrue(mismatch.context["form"].has_error("new_password2"))

        weak = self.client.post(
            url,
            {
                "old_password": self.CURRENT_PASSWORD,
                "new_password1": "Weak-123!",
                "new_password2": "Weak-123!",
            },
        )
        self.assertContains(weak, "at least 12 characters")
        self.assertTrue(
            get_user_model().objects.get(pk=self.owner.pk).check_password(
                self.CURRENT_PASSWORD
            )
        )

    def test_successful_change_notifies_verified_email_and_invalidates_sessions(self):
        self.client.force_login(self.owner)
        previous_session = Client()
        previous_session.force_login(self.owner)

        response = self.client.post(
            reverse("admin_password_change"),
            {
                "old_password": self.CURRENT_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertRedirects(
            response,
            reverse("admin_password_change_complete"),
            fetch_redirect_response=False,
        )
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password(self.NEW_PASSWORD))
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [settings.ADMIN_RECOVERY_EMAIL])
        self.assertIn("password updated", mail.outbox[0].subject.lower())
        self.assertNotIn(self.NEW_PASSWORD, mail.outbox[0].body)
        self.assertTrue(
            AdminActivity.objects.filter(
                user=self.owner.username,
                action="password_change",
            ).exists()
        )

        completion = self.client.get(reverse("admin_password_change_complete"))
        self.assertContains(completion, "Password Updated")
        self.assertContains(completion, "provider accepted a security notification")
        self.assertEqual(self.client.get("/admin/").status_code, 302)
        self.assertEqual(previous_session.get("/admin/").status_code, 302)
        self.assertFalse(
            self.client.login(
                username=self.owner.username,
                password=self.CURRENT_PASSWORD,
            )
        )
        self.assertTrue(
            self.client.login(
                username=self.owner.username,
                password=self.NEW_PASSWORD,
            )
        )

    def test_change_without_verified_recovery_email_reports_notification_failure(self):
        recovery_email = AdminRecoveryEmail.objects.get(user=self.owner)
        recovery_email.otp_verified_at = None
        recovery_email.save(update_fields=["otp_verified_at"])
        self.client.force_login(self.owner)

        response = self.client.post(
            reverse("admin_password_change"),
            {
                "old_password": self.CURRENT_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertRedirects(
            response,
            reverse("admin_password_change_complete"),
            fetch_redirect_response=False,
        )
        self.assertEqual(mail.outbox, [])
        completion = self.client.get(reverse("admin_password_change_complete"))
        self.assertContains(completion, "No verified recovery email is available")
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password(self.NEW_PASSWORD))

    def test_incorrect_current_password_attempts_are_rate_limited(self):
        self.client.force_login(self.owner)
        url = reverse("admin_password_change")
        payload = {
            "old_password": "Incorrect-Current-Password!",
            "new_password1": self.NEW_PASSWORD,
            "new_password2": self.NEW_PASSWORD,
        }
        for attempt in range(SecurityPolicy.current().max_failed_login_attempts):
            self.assertEqual(
                self.client.post(
                    url,
                    payload,
                    REMOTE_ADDR=f"198.51.100.{attempt + 1}",
                ).status_code,
                200,
            )

        limited = self.client.post(url, payload, REMOTE_ADDR="198.51.100.200")
        self.assertEqual(limited.status_code, 429)
        self.assertTrue(limited.has_header("Retry-After"))
        self.assertNotIn(b"Incorrect-Current-Password", limited.content)
        self.owner.refresh_from_db()
        self.assertTrue(self.owner.check_password(self.CURRENT_PASSWORD))

    def test_password_change_requires_csrf(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.owner)
        response = client.post(
            reverse("admin_password_change"),
            {
                "old_password": self.CURRENT_PASSWORD,
                "new_password1": self.NEW_PASSWORD,
                "new_password2": self.NEW_PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 403)

    def test_completion_page_cannot_be_used_to_fake_a_success(self):
        response = self.client.get(reverse("admin_password_change_complete"))
        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login/", response["Location"])
