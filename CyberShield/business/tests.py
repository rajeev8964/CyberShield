import uuid
from datetime import timedelta
from decimal import Decimal

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.exceptions import ValidationError
from django.test import Client as TestClient
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import (
    AdminNotification,
    Client,
    Enquiry,
    Invoice,
    MeetingRequest,
    Payment,
    Project,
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
        self.assertEqual(AdminNotification.objects.count(), 1)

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


class AdminDashboardDataTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin_user = get_user_model().objects.create_superuser(
            username="dashboard-owner",
            email="owner@example.test",
            password="Secure-test-Password-932!",
        )
        cls.client_record = Client.objects.create(name="Dashboard Test Client")
        cls.project_record = Project.objects.create(
            client=cls.client_record,
            name="Real project record",
            status=Project.Status.ACTIVE,
            progress=25,
        )

    def test_dashboard_uses_database_counts(self):
        self.client.force_login(self.admin_user)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Total clients")
        self.assertContains(response, "Active projects")
        self.assertContains(response, "Active projects &amp; upcoming work")
        self.assertContains(response, "Real project record")
        self.assertContains(response, "1")
        self.assertContains(response, "No enquiries have been received yet.")
        self.assertContains(response, "Request completed")
        self.assertNotContains(response, "Application health</span><strong>Healthy")

    def test_dashboard_revenue_and_pending_balance_use_real_payment_records(self):
        invoice = Invoice.objects.create(
            number="TEST-INV-001",
            client=self.client_record,
            total_amount=Decimal("500.00"),
            status=Invoice.Status.SENT,
        )
        Payment.objects.create(invoice=invoice, amount=Decimal("200.00"))
        self.client.force_login(self.admin_user)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "₹300.00")
        self.assertContains(response, "₹200.00")

    def test_dashboard_search_uses_accessible_admin_search_fields(self):
        self.client.force_login(self.admin_user)
        response = self.client.get("/admin/", {"q": "Dashboard Test Client"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Search results for")
        self.assertContains(response, "Dashboard Test Client")

    def test_staff_dashboard_hides_metrics_and_links_without_model_permissions(self):
        staff_user = get_user_model().objects.create_user(
            username="dashboard-limited-staff",
            password="Secure-test-Password-933!",
            is_staff=True,
        )
        self.client.force_login(staff_user)
        response = self.client.get("/admin/", {"q": "Dashboard Test Client"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "No business metrics are available")
        self.assertContains(response, "No matching records were found")
        self.assertEqual(response.context["search_results"], [])
        self.assertNotContains(response, "Total clients")

    def test_staff_dashboard_shows_only_permitted_module_data(self):
        staff_user = get_user_model().objects.create_user(
            username="dashboard-client-viewer",
            password="Secure-test-Password-934!",
            is_staff=True,
        )
        permission = Permission.objects.get(
            content_type__app_label="business",
            codename="view_client",
        )
        staff_user.user_permissions.add(permission)
        self.client.force_login(staff_user)
        response = self.client.get("/admin/", {"q": "Dashboard Test Client"})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Total clients")
        self.assertContains(response, "Clients")
        self.assertContains(response, "Dashboard Test Client")
        self.assertNotContains(response, "Total enquiries")
        self.assertNotContains(response, "Enquiries")
        self.assertNotContains(response, "Database overview")
        self.assertContains(response, "Database diagnostics are not available")

    def test_quick_actions_follow_add_permissions(self):
        staff_user = get_user_model().objects.create_user(
            username="dashboard-client-creator",
            password="Secure-test-Password-935!",
            is_staff=True,
        )
        self.client.force_login(staff_user)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["quick_actions"], [])
        self.assertNotContains(response, "Add client")

        permission = Permission.objects.get(
            content_type__app_label="business",
            codename="add_client",
        )
        staff_user.user_permissions.add(permission)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["quick_actions"],
            [{"label": "Add client", "url": reverse("admin:business_client_add")}],
        )

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.smtp.EmailBackend",
        EMAIL_HOST="",
        EMAIL_HOST_USER="",
        EMAIL_HOST_PASSWORD="",
        DEFAULT_FROM_EMAIL="",
        EMAIL_SENDER_CONFIGURED=False,
    )
    def test_dashboard_does_not_claim_unconfigured_email_is_connected(self):
        self.client.force_login(self.admin_user)
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Password reset email")
        self.assertContains(response, "Setup required")
        self.assertNotContains(response, "Connected</strong>")
