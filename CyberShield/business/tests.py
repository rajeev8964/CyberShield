import uuid
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.exceptions import ValidationError
from django.test import Client as TestClient
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import (
    Client,
    Enquiry,
    MeetingRequest,
    SecurityReport,
    SupportTicket,
)


class ContactSubmissionTests(TestCase):
    def setUp(self):
        self.client = TestClient(enforce_csrf_checks=True)
        csrf = self.client.get("/api/csrf/")
        self.csrf_token = csrf.json()["csrfToken"]

    def submit(self, **overrides):
        preferred = timezone.localtime() + timedelta(days=2)
        values = {
            "idempotency_key": str(uuid.uuid4()),
            "request_type": Enquiry.RequestType.GENERAL,
            "fullName": "Test Customer",
            "email": "customer@example.test",
            "phone": "+91 9876543210",
            "company": "",
            "service": "Website Development",
            "budget": "",
            "subject": "Website enquiry",
            "message": "Please contact me about my project.",
            "targetWebsite": "",
            "authorized": "",
            "preferredTime": preferred.strftime("%Y-%m-%dT%H:%M"),
            "privacy": "on",
            "website_url": "",
        }
        values.update(overrides)
        return self.client.post(
            "/api/contact/",
            values,
            HTTP_X_CSRFTOKEN=self.csrf_token,
        )

    def test_contact_submission_is_saved_and_idempotent(self):
        submission_key = str(uuid.uuid4())
        first = self.submit(idempotency_key=submission_key)
        self.assertEqual(first.status_code, 201)
        self.assertTrue(first.json()["saved"])
        self.assertEqual(Enquiry.objects.count(), 1)

        duplicate = self.submit(idempotency_key=submission_key)
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json()["duplicate"])
        self.assertEqual(duplicate.json()["reference"], first.json()["reference"])
        self.assertEqual(Enquiry.objects.count(), 1)

    def test_contact_submission_requires_csrf(self):
        response = TestClient(enforce_csrf_checks=True).post(
            "/api/contact/",
            {"request_type": Enquiry.RequestType.GENERAL},
        )
        self.assertEqual(response.status_code, 403)

    def test_meeting_requests_remain_pending(self):
        future = timezone.localtime() + timedelta(days=3)
        response = self.submit(
            request_type=Enquiry.RequestType.CONSULTATION,
            preferredTime=future.strftime("%Y-%m-%dT%H:%M"),
        )
        self.assertEqual(response.status_code, 201)
        meeting = MeetingRequest.objects.get(enquiry__reference=response.json()["reference"])
        self.assertEqual(meeting.status, MeetingRequest.Status.PENDING)

    def test_security_audit_requires_target_and_authorization(self):
        response = self.submit(
            request_type=Enquiry.RequestType.SECURITY_AUDIT,
            targetWebsite="https://example.test",
            authorized="",
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Enquiry.objects.exists())

        response = self.submit(
            idempotency_key=str(uuid.uuid4()),
            request_type=Enquiry.RequestType.SECURITY_AUDIT,
            targetWebsite="https://example.test",
            authorized="on",
        )
        self.assertEqual(response.status_code, 201)
        enquiry = Enquiry.objects.get(reference=response.json()["reference"])
        self.assertTrue(enquiry.authorized)

    def test_support_request_creates_ticket(self):
        response = self.submit(request_type=Enquiry.RequestType.SUPPORT)
        self.assertEqual(response.status_code, 201)
        ticket = SupportTicket.objects.get(enquiry__reference=response.json()["reference"])
        self.assertEqual(ticket.status, SupportTicket.Status.OPEN)

    def test_public_submission_rate_limit(self):
        for _ in range(5):
            response = self.submit()
            self.assertEqual(response.status_code, 201)
        response = self.submit()
        self.assertEqual(response.status_code, 429)

    def test_service_directory_is_database_backed(self):
        response = self.client.get("/api/services/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["services"]), 52)

    @override_settings(
        EMAIL_BACKEND="transactional_provider.EmailBackend",
        EMAIL_CUSTOM_BACKEND_CONFIGURED=True,
        EMAIL_SENDER_CONFIGURED=True,
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
    )
    def test_contact_notifications_use_configured_transactional_backend(self):
        with patch("business.views.send_mail", return_value=1) as send_mail:
            response = self.submit()

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json()["emailSent"])
        self.assertEqual(send_mail.call_count, 2)

    def test_non_staff_cannot_download_security_reports(self):
        owner = Client.objects.create(name="Report Owner")
        report = SecurityReport.objects.create(
            client=owner,
            title="Private report",
            report_type="VAPT",
            severity=SecurityReport.Severity.HIGH,
            file="",
        )
        account = get_user_model().objects.create_user(
            username="regular", password="Not-an-admin-Password-21!"
        )
        self.client.force_login(account)
        response = self.client.get(
            reverse("private-download", args=("security-report", report.pk))
        )
        self.assertEqual(response.status_code, 302)

    def test_staff_without_report_model_permission_cannot_download(self):
        owner = Client.objects.create(name="Restricted Report Owner")
        report = SecurityReport.objects.create(
            client=owner,
            title="Restricted report",
            report_type="VAPT",
            severity=SecurityReport.Severity.HIGH,
            file="",
        )
        account = get_user_model().objects.create_user(
            username="staff-without-report-permission",
            password="Secure-test-Password-851!",
            is_staff=True,
        )
        self.client.force_login(account)
        response = self.client.get(
            reverse("private-download", args=("security-report", report.pk))
        )
        self.assertEqual(response.status_code, 404)

    def test_staff_with_report_view_permission_can_download(self):
        owner = Client.objects.create(name="Permitted Report Owner")
        report = SecurityReport.objects.create(
            client=owner,
            title="Permitted report",
            report_type="VAPT",
            severity=SecurityReport.Severity.HIGH,
            file=SimpleUploadedFile("permitted.pdf", b"%PDF-1.4 authorized report"),
        )
        account = get_user_model().objects.create_user(
            username="staff-with-report-view-permission",
            password="Secure-test-Password-852!",
            is_staff=True,
        )
        permission = Permission.objects.get(
            content_type__app_label="business",
            codename="view_securityreport",
        )
        account.user_permissions.add(permission)
        self.client.force_login(account)
        try:
            response = self.client.get(
                reverse("private-download", args=("security-report", report.pk))
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(b"".join(response.streaming_content), b"%PDF-1.4 authorized report")
        finally:
            if report.file:
                report.file.delete(save=False)

    def test_private_report_download_requires_staff_and_serves_attachment(self):
        owner = Client.objects.create(name="Secure Report Client")
        report = SecurityReport.objects.create(
            client=owner,
            title="Secure PDF",
            report_type="VAPT",
            severity=SecurityReport.Severity.HIGH,
            file=SimpleUploadedFile("test.pdf", b"%PDF-1.4 private test report"),
        )
        try:
            response = self.client.get(
                reverse("private-download", args=("security-report", report.pk))
            )
            self.assertEqual(response.status_code, 302)
            admin_user = get_user_model().objects.create_superuser(
                username="secure-download-admin",
                email="download-admin@example.test",
                password="Secure-test-Password-724!",
            )
            self.client.force_login(admin_user)
            response = self.client.get(
                reverse("private-download", args=("security-report", report.pk))
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "application/pdf")
            self.assertIn("attachment", response["Content-Disposition"])
            self.assertEqual(b"".join(response.streaming_content), b"%PDF-1.4 private test report")
        finally:
            if report.file:
                report.file.delete(save=False)

    def test_report_upload_rejects_non_pdf_and_oversized_files(self):
        from .models import validate_private_pdf

        with self.assertRaises(ValidationError):
            validate_private_pdf(SimpleUploadedFile("wrong.pdf", b"not a pdf"))
        with self.assertRaises(ValidationError):
            validate_private_pdf(SimpleUploadedFile("large.pdf", b"%PDF-" + b"x" * (25 * 1024 * 1024)))


class RemovedDashboardRouteTests(TestCase):
    def setUp(self):
        account = get_user_model().objects.create_superuser(
            username="removed-dashboard-admin",
            email="removed-dashboard-admin@example.test",
            password="Secure-test-Removed-Dashboard-836!",
        )
        self.client.force_login(account)

    def test_dashboard_only_routes_are_not_registered(self):
        for url in (
            "/api/admin/project/create/",
            "/admin/invoice/1/pdf/",
            "/admin/dashboard/enquiry/1/accept/",
        ):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 404)

    def test_default_admin_index_remains_available(self):
        account = get_user_model().objects.create_superuser(
            username="default-admin",
            email="default-admin@example.test",
            password="Secure-test-Default-Admin-283!",
        )
        self.client.force_login(account)
        response = self.client.get(reverse("admin:index"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Site administration")
        self.assertNotContains(response, "Business overview")
