import uuid
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.exceptions import ValidationError
from django.test import Client as TestClient
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import (
    AdminActivity,
    Client,
    ClientFeedback,
    Enquiry,
    Expense,
    Invoice,
    MeetingRequest,
    Payment,
    Project,
    ProjectDocument,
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
            self.assertTrue(
                AdminActivity.objects.filter(
                    user=admin_user.username,
                    action="document_download",
                    object_id=str(report.pk),
                ).exists()
            )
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
        self.assertContains(response, "FOUNDER CONTROL CENTER")
        self.assertNotContains(response, "Business overview")


class ClientFeedbackTests(TestCase):
    def setUp(self):
        self.client = TestClient(enforce_csrf_checks=True)
        csrf = self.client.get("/api/csrf/")
        self.csrf_token = csrf.json()["csrfToken"]

    def submit(self, **overrides):
        values = {
            "idempotency_key": str(uuid.uuid4()),
            "client_name": "Verified Customer",
            "email": "private-client@example.test",
            "company": "Example Company",
            "service": "Website Development",
            "project_reference": "CS-TEST-001",
            "rating": "5",
            "feedback": "Cyber Shield delivered a responsive and professional website.",
            "consent": "on",
            "website_url": "",
        }
        values.update(overrides)
        return self.client.post(
            "/api/feedback/",
            values,
            HTTP_X_CSRFTOKEN=self.csrf_token,
        )

    def test_feedback_submission_is_saved_and_idempotent(self):
        key = str(uuid.uuid4())
        first = self.submit(idempotency_key=key)
        self.assertEqual(first.status_code, 201)
        self.assertEqual(ClientFeedback.objects.count(), 1)
        feedback = ClientFeedback.objects.get()
        self.assertEqual(feedback.status, ClientFeedback.Status.PENDING)
        self.assertTrue(feedback.consent)

        duplicate = self.submit(idempotency_key=key)
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json()["duplicate"])
        self.assertEqual(ClientFeedback.objects.count(), 1)

    def test_feedback_submission_requires_csrf_and_honeypot(self):
        response = TestClient(enforce_csrf_checks=True).post(
            "/api/feedback/",
            {"client_name": "No CSRF"},
        )
        self.assertEqual(response.status_code, 403)

        response = self.submit(website_url="https://spam.example")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(ClientFeedback.objects.exists())

    def test_published_feedback_requires_approved_verified_consent(self):
        approved = ClientFeedback.objects.create(
            client_name="Approved Customer",
            email="approved-private@example.test",
            company="Approved Company",
            service="Website Development",
            rating=5,
            feedback="A genuine approved review.",
            consent=True,
            verified=True,
            status=ClientFeedback.Status.APPROVED,
        )
        ClientFeedback.objects.create(
            client_name="Pending Customer",
            email="pending-private@example.test",
            service="Website Development",
            rating=4,
            feedback="Not published yet.",
            consent=True,
            status=ClientFeedback.Status.PENDING,
        )
        ClientFeedback.objects.create(
            client_name="Unverified Customer",
            email="unverified-private@example.test",
            service="Website Development",
            rating=3,
            feedback="Not verified.",
            consent=True,
            verified=False,
            status=ClientFeedback.Status.APPROVED,
        )

        response = self.client.get("/api/feedback/published/")
        self.assertEqual(response.status_code, 200)
        feedback = response.json()["feedback"]
        self.assertEqual(len(feedback), 1)
        self.assertEqual(feedback[0]["client_name"], approved.client_name)
        self.assertNotIn("email", feedback[0])


class AdminDashboardTests(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser(
            username="dashboard-admin",
            email="dashboard-admin@example.test",
            password="Secure-test-Dashboard-921!",
        )
        self.client.force_login(self.admin)

    def create_enquiry(self, **overrides):
        values = {
            "full_name": "Dashboard Customer",
            "email": "customer@example.test",
            "phone": "+91 9876543210",
            "service": "Website Development",
            "subject": "New website",
            "message": "Please build a secure website.",
            "request_type": Enquiry.RequestType.GENERAL,
            "status": Enquiry.Status.NEW,
        }
        values.update(overrides)
        return Enquiry.objects.create(**values)

    def test_dashboard_uses_database_counts(self):
        client = Client.objects.create(name="Counted Client")
        self.create_enquiry()
        Project.objects.create(
            client=client,
            name="Pending",
            status=Project.Status.PENDING,
        )
        Project.objects.create(
            client=client,
            name="Active",
            status=Project.Status.ACTIVE,
        )
        Project.objects.create(
            client=client,
            name="Completed",
            status=Project.Status.COMPLETED,
        )
        Project.objects.create(
            client=client,
            name="On hold",
            status=Project.Status.ON_HOLD,
        )
        invoice = Invoice.objects.create(
            number="DASHBOARD-001",
            client=client,
            total_amount="1000.00",
        )
        Payment.objects.create(invoice=invoice, amount="400.00")
        Expense.objects.create(description="Hosting", amount="100.00")

        response = self.client.get(reverse("admin:index"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["counts"]["clients"], 1)
        self.assertEqual(response.context["counts"]["new_requests"], 1)
        self.assertEqual(response.context["counts"]["new_enquiries"], 1)
        self.assertEqual(response.context["counts"]["enquiries"], 1)
        self.assertEqual(response.context["counts"]["new_projects"], 1)
        self.assertEqual(response.context["counts"]["pending_projects"], 1)
        self.assertEqual(response.context["counts"]["active_projects"], 1)
        self.assertEqual(response.context["counts"]["completed_projects"], 1)
        self.assertEqual(response.context["counts"]["on_hold_projects"], 1)
        self.assertEqual(response.context["counts"]["total_revenue"], 400)
        self.assertEqual(response.context["counts"]["pending_payments"], 600)
        self.assertEqual(response.context["counts"]["total_expenses"], 100)
        self.assertEqual(response.context["counts"]["net_recorded_profit"], 300)
        self.assertContains(response, "Net recorded profit")

    def test_superuser_with_no_business_records_sees_complete_dashboard_navigation(self):
        response = self.client.get(reverse("admin:index"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["nav_counts"], {})
        self.assertNotContains(response, "notification-dot")
        for label in (
            "Total clients",
            "Active projects",
            "New enquiries",
            "Revenue &amp; expenses",
            "Project status",
            "Pending projects",
            "Completed projects",
            "Team",
            "Tasks",
            "Security assessments",
            "Activity logs",
            "User accounts",
            "Permission groups",
        ):
            self.assertContains(response, label)
        self.assertNotContains(response, "Dashboard access is limited")

    def test_pending_navigation_counts_are_available_on_dashboard_pages(self):
        self.create_enquiry()

        response = self.client.get(reverse("dashboard:client-list"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["nav_counts"]["requests"], 1)
        self.assertEqual(response.context["nav_counts"]["enquiries"], 1)
        self.assertContains(response, "notification-dot")

    def test_dashboard_analytics_are_year_filtered_and_database_backed(self):
        today = timezone.localdate()
        client = Client.objects.create(name="Current Year Client")
        invoice = Invoice.objects.create(
            number="DASHBOARD-ANALYTICS",
            client=client,
            total_amount="500.00",
        )
        Payment.objects.create(
            invoice=invoice,
            amount="325.00",
            received_at=today,
        )
        Expense.objects.create(
            description="Current year hosting",
            amount="50.00",
            incurred_at=today,
        )
        self.create_enquiry(request_type=Enquiry.RequestType.GENERAL)
        self.create_enquiry(request_type=Enquiry.RequestType.SUPPORT)

        old_client = Client.objects.create(name="Previous Year Client")
        Client.objects.filter(pk=old_client.pk).update(
            created_at=timezone.make_aware(
                timezone.datetime(today.year - 1, 6, 1)
            )
        )

        response = self.client.get(
            reverse("admin:index"),
            {"year": today.year},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["selected_year"], today.year)
        chart_data = response.context["chart_data"]
        month = today.month - 1
        self.assertEqual(chart_data["revenue"][month], 325.0)
        self.assertEqual(chart_data["expenses"][month], 50.0)
        self.assertEqual(chart_data["net"][month], 275.0)
        self.assertEqual(chart_data["clients"][month], 1)
        self.assertEqual(chart_data["enquiries"][month], 1)
        self.assertEqual(chart_data["requests"][month], 1)

    def test_global_search_returns_authorized_business_records(self):
        term = "GlobalLookup-2027"
        client = Client.objects.create(name=term)
        Project.objects.create(client=client, name=term)
        Invoice.objects.create(
            number=term,
            client=client,
            total_amount="250.00",
        )
        self.create_enquiry(subject=term)

        response = self.client.get(reverse("admin:index"), {"q": term})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            {result["type"] for result in response.context["search_results"]},
            {"Client", "Project", "Enquiry", "Invoice"},
        )

    def test_dashboard_does_not_expose_finance_without_view_permissions(self):
        client = Client.objects.create(name="Hidden Finance Client")
        Invoice.objects.create(
            number="PRIVATE-FINANCE-RECORD",
            client=client,
            total_amount="1200.00",
        )
        user = get_user_model().objects.create_user(
            username="dashboard-no-finance",
            password="Secure-test-No-Finance-514!",
            is_staff=True,
        )
        permissions = Permission.objects.filter(
            content_type__app_label="business",
            codename__in=("view_client", "view_enquiry", "view_project"),
        )
        user.user_permissions.add(*permissions)
        self.client.force_login(user)

        response = self.client.get(
            reverse("admin:index"),
            {"q": "PRIVATE-FINANCE-RECORD"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("revenue", response.context["chart_data"])
        self.assertNotIn("total_revenue", response.context["counts"])
        self.assertEqual(response.context["search_results"], [])
        self.assertNotContains(response, "Pending payments")
        self.assertNotContains(response, "Record payment")

    def test_feedback_approval_requires_verification_and_consent(self):
        feedback = ClientFeedback.objects.create(
            client_name="Approval Customer",
            email="approval@example.test",
            service="Website Development",
            rating=5,
            feedback="A real client review.",
            consent=True,
        )
        url = reverse("dashboard:feedback-detail", args=(feedback.pk,))

        response = self.client.post(
            url,
            {
                "status": ClientFeedback.Status.APPROVED,
                "verified": "",
                "admin_notes": "Verification incomplete.",
            },
        )
        self.assertEqual(response.status_code, 200)
        feedback.refresh_from_db()
        self.assertEqual(feedback.status, ClientFeedback.Status.PENDING)

        response = self.client.post(
            url,
            {
                "status": ClientFeedback.Status.APPROVED,
                "verified": "on",
                "admin_notes": "Confirmed directly with the client.",
            },
        )
        self.assertEqual(response.status_code, 302)
        feedback.refresh_from_db()
        self.assertEqual(feedback.status, ClientFeedback.Status.APPROVED)
        self.assertTrue(feedback.verified)
        self.assertEqual(feedback.reviewed_by, self.admin)
        self.assertIsNotNone(feedback.reviewed_at)

    def test_dashboard_requires_staff_with_business_permissions(self):
        self.client.logout()
        response = self.client.get(reverse("dashboard:index"))
        self.assertEqual(response.status_code, 302)

        restricted = get_user_model().objects.create_user(
            username="restricted-dashboard",
            email="restricted-dashboard@example.test",
            password="Secure-test-Restricted-991!",
            is_staff=True,
        )
        self.client.force_login(restricted)
        response = self.client.get(reverse("dashboard:index"), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Dashboard access is limited")

    def test_accepted_enquiry_converts_only_once(self):
        enquiry = self.create_enquiry(status=Enquiry.Status.ACCEPTED)
        url = reverse("dashboard:enquiry-convert", args=(enquiry.pk,))

        first = self.client.post(url)
        second = self.client.post(url)

        self.assertEqual(first.status_code, 302)
        self.assertEqual(second.status_code, 302)
        self.assertEqual(Project.objects.filter(source_enquiry=enquiry).count(), 1)
        project = Project.objects.get(source_enquiry=enquiry)
        self.assertEqual(project.status, Project.Status.PENDING)
        self.assertEqual(project.client.email, enquiry.email)

    def test_admin_can_create_and_edit_clients(self):
        create = self.client.post(
            reverse("dashboard:client-add"),
            {
                "name": "Managed Customer",
                "company": "Managed Company",
                "email": "managed@example.test",
                "phone": "+91 9876543210",
                "address": "Test address",
                "status": Client.Status.ACTIVE,
                "requirements": "Security review",
                "history": "Initial history",
                "notes": "",
            },
        )
        self.assertEqual(create.status_code, 302)
        client = Client.objects.get(email="managed@example.test")

        edit = self.client.post(
            reverse("dashboard:client-detail", args=(client.pk,)),
            {
                "name": "Managed Customer",
                "company": "Managed Company",
                "email": "managed@example.test",
                "phone": "+91 9876543210",
                "address": "Updated address",
                "status": Client.Status.ACTIVE,
                "requirements": "Updated security review",
                "history": "Updated history",
                "notes": "",
            },
        )
        self.assertEqual(edit.status_code, 302)
        client.refresh_from_db()
        self.assertEqual(client.requirements, "Updated security review")
        self.assertEqual(client.history, "Updated history")
        self.assertTrue(
            AdminActivity.objects.filter(action="client_created").exists()
        )
        self.assertTrue(
            AdminActivity.objects.filter(action="client_updated").exists()
        )

    @override_settings(
        EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
        DEFAULT_FROM_EMAIL="Cyber Shield <security@cybershield.test>",
    )
    def test_enquiry_response_is_saved_and_sent(self):
        enquiry = self.create_enquiry()
        response = self.client.post(
            reverse("dashboard:enquiry-detail", args=(enquiry.pk,)),
            {
                "status": Enquiry.Status.ACCEPTED,
                "priority": Enquiry.Priority.HIGH,
                "admin_response": "We have accepted your request.",
            },
        )

        self.assertEqual(response.status_code, 302)
        enquiry.refresh_from_db()
        self.assertEqual(enquiry.status, Enquiry.Status.ACCEPTED)
        self.assertEqual(enquiry.admin_response, "We have accepted your request.")
        self.assertIsNotNone(enquiry.responded_at)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, [enquiry.email])

    def test_project_status_change_moves_private_document_folder(self):
        client = Client.objects.create(name="Document Client")
        project = Project.objects.create(
            client=client,
            name="Foldered Project",
            status=Project.Status.PENDING,
        )
        document = ProjectDocument.objects.create(
            project=project,
            title="Private PDF",
            file=SimpleUploadedFile("private.pdf", b"%PDF-test"),
        )
        try:
            self.assertIn("projects/pending/", document.file.name)
            project.status = Project.Status.COMPLETED
            project.save(update_fields=["status"])
            document.refresh_from_db()
            self.assertIn("projects/completed/", document.file.name)
        finally:
            if document.file:
                document.file.delete(save=False)

    def test_project_add_loads_with_no_clients_and_rejects_invalid_input(self):
        response = self.client.get(reverse("dashboard:project-add"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Save Project")
        self.assertFalse(response.context["form"].fields["client"].queryset.exists())

        invalid = self.client.post(
            reverse("dashboard:project-add"),
            {
                "client": "",
                "name": "",
                "service_category": Project.ServiceCategory.CYBER_SECURITY,
                "status": Project.Status.PENDING,
                "progress": "0",
                "start_date": "",
                "deadline": "",
            },
        )

        self.assertEqual(invalid.status_code, 200)
        self.assertTrue(invalid.context["form"].errors)
        self.assertFalse(Project.objects.exists())

    def test_client_identifier_generation_avoids_existing_code_collisions(self):
        Client.objects.create(
            client_id="CS-C-00002",
            name="Existing client with reserved identifier",
        )

        generated_client = Client.objects.create(name="Generated identifier client")

        self.assertNotEqual(generated_client.client_id, "CS-C-00002")
        self.assertTrue(generated_client.client_id.startswith("CS-C-00002-"))

    def test_project_add_requires_login_and_existing_add_permission(self):
        add_url = reverse("dashboard:project-add")
        self.client.logout()

        unauthenticated = self.client.get(add_url)
        self.assertEqual(unauthenticated.status_code, 302)
        self.assertIn("/admin/login/", unauthenticated["Location"])

        staff_user = get_user_model().objects.create_user(
            username="project-add-no-permission",
            password="Secure-test-Project-Add-782!",
            is_staff=True,
        )
        self.client.force_login(staff_user)
        forbidden = self.client.get(add_url)

        self.assertEqual(forbidden.status_code, 403)
        self.assertContains(forbidden, "This area is restricted.", status_code=403)
        self.assertFalse(Project.objects.exists())

    def test_project_add_avoids_existing_generated_code_collisions(self):
        client = Client.objects.create(name="Existing Project Client")
        colliding_code = f"CS-{timezone.localdate():%Y}-002"
        Project.objects.create(
            client=client,
            name="Existing project with reserved code",
            project_code=colliding_code,
        )
        second_client = Client.objects.create(name="New Project Client")

        response = self.client.post(
            reverse("dashboard:project-add"),
            {
                "project_code": "",
                "client": second_client.pk,
                "name": "Generated code collision",
                "service_category": Project.ServiceCategory.CYBER_SECURITY,
                "status": Project.Status.PENDING,
                "progress": "0",
                "start_date": "",
                "deadline": "",
            },
        )

        self.assertEqual(response.status_code, 302)
        project = Project.objects.get(name="Generated code collision")
        self.assertNotEqual(project.project_code, colliding_code)
        self.assertTrue(project.project_code.startswith(colliding_code + "-"))
        self.assertEqual(Project.objects.count(), 2)

    def test_admin_can_create_edit_and_upload_project_records(self):
        client = Client.objects.create(name="Managed Client")
        add_form = self.client.get(reverse("dashboard:project-add"))
        self.assertEqual(add_form.status_code, 200)

        create = self.client.post(
            reverse("dashboard:project-add"),
            {
                "client": client.pk,
                "name": "Managed Project",
                "requirements": "Security assessment",
                "service_category": Project.ServiceCategory.CYBER_SECURITY,
                "status": Project.Status.PENDING,
                "progress": 0,
                "start_date": "",
                "deadline": "",
            },
        )
        self.assertEqual(create.status_code, 302)
        project = Project.objects.get(name="Managed Project")
        dashboard = self.client.get(reverse("admin:index"))
        self.assertContains(dashboard, "Managed Project")

        edit = self.client.post(
            reverse("dashboard:project-detail", args=(project.pk,)),
            {
                "action": "update",
                "client": client.pk,
                "name": "Managed Project",
                "requirements": "Updated security assessment",
                "service_category": Project.ServiceCategory.CYBER_SECURITY,
                "status": Project.Status.ACTIVE,
                "progress": 25,
                "start_date": "",
                "deadline": "",
            },
        )
        self.assertEqual(edit.status_code, 302)
        project.refresh_from_db()
        self.assertEqual(project.status, Project.Status.ACTIVE)
        self.assertEqual(project.progress, 25)

        upload = self.client.post(
            reverse("dashboard:project-detail", args=(project.pk,)),
            {
                "action": "upload",
                "title": "Private scope",
                "file": SimpleUploadedFile("scope.pdf", b"%PDF-private"),
            },
        )
        self.assertEqual(upload.status_code, 302)
        document = ProjectDocument.objects.get(project=project)
        try:
            self.assertEqual(document.title, "Private scope")
            self.assertIn("projects/active/", document.file.name)
        finally:
            if document.file:
                document.file.delete(save=False)
