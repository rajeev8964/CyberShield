import csv
import io
from datetime import timedelta
from decimal import Decimal
from urllib.parse import urlsplit

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from openpyxl import Workbook
from PIL import Image
from pypdf import PdfWriter

from .models import (
    CallingAdminNotification,
    Client,
    CommissionRule,
    Employee,
    Enquiry,
    ExecutiveCommission,
    ExecutiveNotification,
    InterestedClientRequest,
    Invoice,
    Lead,
    LeadAssignment,
    LeadAssignmentBatch,
    LeadAssignmentDocument,
    LeadCall,
    Payment,
    PasswordSecurityEvent,
    Project,
)


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class CallingExecutiveCRMTests(TestCase):
    def valid_png(self, name="profile.png"):
        output = io.BytesIO()
        Image.new("RGB", (2, 2), color=(0, 120, 220)).save(output, format="PNG")
        return SimpleUploadedFile(name, output.getvalue(), content_type="image/png")

    def tearDown(self):
        for document in LeadAssignmentDocument.objects.all():
            document.file.delete(save=False)
        super().tearDown()

    def assignment_pdf(self):
        output = io.BytesIO()
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        writer.write(output)
        return SimpleUploadedFile("client-list.pdf", output.getvalue(), content_type="application/pdf")

    def setUp(self):
        User = get_user_model()
        self.executive_user = User.objects.create_user(
            username="CE-001",
            email="exec@example.test",
            password="Secure-test-Password-851!",
            first_name="Casey",
            is_staff=False,
            is_superuser=False,
        )
        self.employee = Employee.objects.create(
            user=self.executive_user,
            employee_id="CE-001",
            name="Casey Executive",
            email=self.executive_user.email,
            phone="+91 9876543210",
            role=Employee.Role.CALLING_EXECUTIVE,
            status=Employee.Status.ACTIVE,
            calling_target=10,
            commission_rate=Decimal("10.00"),
            profile_completed=True,
        )
        self.admin = User.objects.create_superuser(
            username="founder",
            email="founder@example.test",
            password="Secure-test-Password-852!",
        )
        self.lead = Lead.objects.create(
            client_name="Asha Customer",
            business_name="Asha Traders",
            phone="+91 (987) 654-3210",
            email="asha@example.test",
            assigned_employee=self.employee,
            outreach_authorized=True,
        )

    def create_second_executive_and_lead(self):
        User = get_user_model()
        user = User.objects.create_user(
            username="CE-002",
            email="other@example.test",
            password="Secure-test-Password-853!",
        )
        employee = Employee.objects.create(
            user=user,
            employee_id="CE-002",
            name="Other Executive",
            email=user.email,
            role=Employee.Role.CALLING_EXECUTIVE,
            profile_completed=True,
        )
        lead = Lead.objects.create(
            client_name="Private Customer",
            phone="9876543211",
            assigned_employee=employee,
            outreach_authorized=True,
        )
        return user, employee, lead

    def test_staff_login_accepts_only_employee_id_without_admin_access(self):
        response = self.client.post(
            reverse("crm:login"),
            {"username": "CE-001", "password": "Secure-test-Password-851!"},
        )
        self.assertRedirects(response, reverse("crm:dashboard"))
        self.assertFalse(self.executive_user.is_staff)
        self.assertFalse(self.executive_user.is_superuser)
        self.assertEqual(self.client.get(reverse("crm:dashboard")).status_code, 200)

        self.client.post(reverse("crm:logout"))
        response = self.client.post(
            reverse("crm:login"),
            {"username": "exec@example.test", "password": "Secure-test-Password-851!"},
        )
        self.assertContains(
            response,
            "The employee ID or password is not correct",
            status_code=200,
        )

    def test_founder_creates_non_admin_executive_and_displays_temporary_password_once(self):
        self.client.force_login(self.admin)
        create_url = reverse("dashboard:calling-executive-add")
        form_response = self.client.get(create_url)
        response = self.client.post(
            create_url,
            {
                "creation_token": form_response.context["creation_token"],
                "status": Employee.Status.ACTIVE,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store, private")
        employee = response.context["employee"]
        temporary_password = response.context["temporary_password"]
        user = get_user_model().objects.get(username=employee.employee_id)
        self.assertEqual(employee.user, user)
        self.assertTrue(user.check_password(temporary_password))
        self.assertTrue(employee.must_change_password)
        self.assertFalse(employee.profile_completed)
        self.assertEqual(employee.name, "")
        self.assertIsNone(employee.email)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertFalse(mail.outbox)
        replay = self.client.post(
            create_url,
            {
                "creation_token": form_response.context["creation_token"],
                "status": Employee.Status.ACTIVE,
            },
        )
        self.assertContains(replay, "form has expired")
        self.assertEqual(
            Employee.objects.filter(role=Employee.Role.CALLING_EXECUTIVE).count(),
            2,
        )

    def test_temporary_credential_requires_change_and_first_login_records_security_events(self):
        self.client.force_login(self.admin)
        create_url = reverse("dashboard:calling-executive-add")
        token = self.client.get(create_url).context["creation_token"]
        create_response = self.client.post(
            create_url,
            {"creation_token": token, "status": Employee.Status.ACTIVE},
        )
        employee = create_response.context["employee"]
        user = employee.user
        temporary_password = create_response.context["temporary_password"]
        login_response = self.client.post(
            reverse("crm:login"),
            {"username": employee.employee_id, "password": temporary_password},
        )
        self.assertRedirects(login_response, reverse("crm:change-password"))
        self.assertRedirects(
            self.client.get(reverse("crm:dashboard")),
            reverse("crm:change-password"),
        )
        changed = self.client.post(
            reverse("crm:change-password"),
            {
                "old_password": temporary_password,
                "new_password1": "Permanent-Executive-Password-951!",
                "new_password2": "Permanent-Executive-Password-951!",
            },
        )
        self.assertRedirects(changed, reverse("crm:profile"))
        employee.refresh_from_db()
        self.assertFalse(employee.must_change_password)
        self.assertEqual(employee.password_change_count, 1)
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(
                employee=employee,
                kind=PasswordSecurityEvent.Kind.FIRST_LOGIN,
            ).exists()
        )
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(
                employee=employee,
                kind=PasswordSecurityEvent.Kind.PASSWORD_CHANGED,
            ).exists()
        )
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                employee=employee,
                kind=CallingAdminNotification.Kind.FIRST_LOGIN,
            ).exists()
        )
        user.refresh_from_db()
        self.assertTrue(user.check_password("Permanent-Executive-Password-951!"))
        completed = self.client.post(
            reverse("crm:profile"),
            {
                "name": "New Executive",
                "email": "new-exec@example.test",
                "phone": "+91 9876543299",
                "alternate_phone": "",
                "date_of_birth": "1998-06-21",
                "address": "20 Example Road",
                "city": "Gwalior",
                "state": "Madhya Pradesh",
                "postal_code": "474002",
                "emergency_contact": "",
                "profile_picture": self.valid_png("new-profile.png"),
            },
        )
        self.assertRedirects(completed, reverse("crm:dashboard"))
        employee.refresh_from_db()
        self.assertTrue(employee.profile_completed)
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                employee=employee,
                kind=CallingAdminNotification.Kind.PROFILE_COMPLETED,
            ).exists()
        )
        employee.profile_picture.delete(save=False)

    def test_staff_portal_routes_are_available_and_use_employee_scoped_data(self):
        self.client.force_login(self.executive_user)
        routes = (
            "crm:dashboard",
            "crm:leads",
            "crm:call-history",
            "crm:follow-ups",
            "crm:clients",
            "crm:commission",
            "crm:notifications",
            "crm:profile",
            "crm:change-password",
        )
        for route in routes:
            with self.subTest(route=route):
                self.assertEqual(self.client.get(reverse(route)).status_code, 200)
        self.assertEqual(self.client.get(reverse("crm:settings")).status_code, 302)

    def test_assignment_upload_import_preview_and_employee_document_isolation(self):
        self.client.force_login(self.admin)
        csv_file = SimpleUploadedFile(
            "contacts.csv",
            b"Client,Business,Phone,Email,City\nPriya Rao,Northwind,9876543201,priya@example.test,Gwalior\n",
            content_type="text/csv",
        )
        workbook_buffer = io.BytesIO()
        workbook = Workbook()
        first = workbook.active
        first.title = "Old"
        first.append(["Name", "Phone"])
        first.append(["Wrong worksheet", "9876543202"])
        second = workbook.create_sheet("Reviewed")
        second.append(["Client", "Phone", "Business"])
        second.append(["Aman Kumar", "+91 9876543203", "Aman Foods"])
        workbook.save(workbook_buffer)
        xlsx_file = SimpleUploadedFile(
            "contacts.xlsx",
            workbook_buffer.getvalue(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        assignment_url = reverse(
            "dashboard:calling-assignment-add-for-employee",
            args=(self.employee.pk,),
        )
        response = self.client.post(
            assignment_url,
            {
                "employee": self.employee.pk,
                "title": "Gwalior outreach",
                "priority": LeadAssignmentBatch.Priority.HIGH,
                "deadline": "",
                "instructions": "Call during business hours.",
                "notes": "North region",
                "files": [csv_file, xlsx_file, self.assignment_pdf()],
            },
        )
        self.assertEqual(response.status_code, 302)
        assignment = LeadAssignmentBatch.objects.get(title="Gwalior outreach")
        self.assertEqual(assignment.documents.count(), 3)
        assignments_page = self.client.get(reverse("dashboard:calling-assignments"))
        self.assertContains(assignments_page, "Gwalior outreach")
        assignment_page = self.client.get(
            reverse("dashboard:calling-assignment-detail", args=(assignment.pk,))
        )
        self.assertContains(assignment_page, "Assigned documents")
        self.assertTrue(
            ExecutiveNotification.objects.filter(
                employee=self.employee,
                title="New lead assignment",
            ).exists()
        )

        csv_document = assignment.documents.get(original_filename="contacts.csv")
        imported = self.client.post(
            reverse("dashboard:calling-assignment-document-import", args=(csv_document.pk,)),
            {
                "action": "import",
                "worksheet": "CSV file",
                "map_client_name": "Client",
                "map_business_name": "Business",
                "map_phone": "Phone",
                "map_email": "Email",
                "map_location": "City",
                "confirm_outreach_authorized": "on",
            },
        )
        self.assertEqual(imported.status_code, 200)
        self.assertEqual(imported.context["summary"]["created"], 1)
        lead = Lead.objects.get(client_name="Priya Rao")
        self.assertEqual(lead.assignment, assignment)
        self.assertEqual(lead.assigned_employee, self.employee)
        duplicate_import = self.client.post(
            reverse("dashboard:calling-assignment-document-import", args=(csv_document.pk,)),
            {
                "action": "import",
                "worksheet": "CSV file",
                "map_client_name": "Client",
                "map_business_name": "Business",
                "map_phone": "Phone",
                "map_email": "Email",
                "map_location": "City",
                "confirm_outreach_authorized": "on",
            },
        )
        self.assertEqual(duplicate_import.context["summary"]["created"], 0)
        self.assertEqual(duplicate_import.context["summary"]["duplicates"], 1)

        xlsx_document = assignment.documents.get(original_filename="contacts.xlsx")
        worksheet_preview = self.client.get(
            reverse("dashboard:calling-assignment-document-preview", args=(xlsx_document.pk,)),
            {"sheet": "Reviewed"},
        )
        self.assertContains(worksheet_preview, "Aman Kumar")
        import_xlsx = self.client.post(
            reverse("dashboard:calling-assignment-document-import", args=(xlsx_document.pk,)),
            {
                "action": "import",
                "worksheet": "Reviewed",
                "map_client_name": "Client",
                "map_phone": "Phone",
                "map_business_name": "Business",
                "confirm_outreach_authorized": "on",
            },
        )
        self.assertEqual(import_xlsx.context["summary"]["created"], 1)
        self.assertFalse(Lead.objects.filter(client_name="Wrong worksheet").exists())

        pdf_document = assignment.documents.get(original_filename="client-list.pdf")
        pdf_preview = self.client.get(
            reverse("dashboard:calling-assignment-document-preview", args=(pdf_document.pk,))
        )
        self.assertEqual(pdf_preview.status_code, 200)
        self.assertContains(pdf_preview, "No selectable text was found")
        inline_pdf = self.client.get(
            reverse("dashboard:calling-assignment-document-download", args=(pdf_document.pk,)),
            {"preview": "1"},
        )
        self.assertEqual(inline_pdf["Content-Type"], "application/pdf")
        self.assertIn("inline", inline_pdf["Content-Disposition"])
        b"".join(inline_pdf.streaming_content)
        inline_pdf.close()

        self.client.force_login(self.executive_user)
        staff_leads = self.client.get(reverse("crm:leads"))
        self.assertContains(staff_leads, "Gwalior outreach")
        self.assertContains(staff_leads, "client-list.pdf")
        assignment_leads = self.client.get(
            reverse("crm:leads"),
            {"assignment": assignment.pk},
        )
        self.assertEqual(assignment_leads.context["leads"].paginator.count, 2)
        staff_preview = self.client.get(
            reverse(
                "crm:assignment-document-preview",
                args=(assignment.pk, csv_document.pk),
            )
        )
        self.assertContains(staff_preview, "Priya Rao")
        download = self.client.get(
            reverse(
                "crm:assignment-document-download",
                args=(assignment.pk, csv_document.pk),
            )
        )
        self.assertEqual(download.status_code, 200)
        self.assertIn("attachment", download["Content-Disposition"])
        self.assertIn(b"Priya Rao", b"".join(download.streaming_content))
        download.close()

        other_user, other_employee, _ = self.create_second_executive_and_lead()
        self.client.force_login(other_user)
        other_assignment_filter = self.client.get(
            reverse("crm:leads"),
            {"assignment": assignment.pk},
        )
        self.assertEqual(other_assignment_filter.status_code, 404)
        denied = self.client.get(
            reverse(
                "crm:assignment-document-download",
                args=(assignment.pk, csv_document.pk),
            )
        )
        self.assertEqual(denied.status_code, 403)

        self.client.force_login(self.executive_user)
        for assigned_lead in assignment.leads.filter(assigned_employee=self.employee):
            call_response = self.client.post(
                reverse("crm:lead-call", args=(assigned_lead.pk,)),
                {
                    "outcome": Lead.Status.CONTACTED,
                    "client_response": "",
                    "notes": "Contacted after assignment",
                    "duration_seconds": "",
                    "follow_up_reason": "",
                    "next_follow_up": "",
                },
            )
            self.assertEqual(call_response.status_code, 302)
        complete_response = self.client.post(
            reverse("crm:assignment-complete", args=(assignment.pk,))
        )
        self.assertEqual(complete_response.status_code, 302)
        assignment.refresh_from_db()
        self.assertEqual(assignment.status, LeadAssignmentBatch.Status.COMPLETED)
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                kind=CallingAdminNotification.Kind.ASSIGNMENT_COMPLETED,
                employee=self.employee,
            ).exists()
        )

    def test_assignment_upload_rejects_invalid_document_content(self):
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse(
                "dashboard:calling-assignment-add-for-employee",
                args=(self.employee.pk,),
            ),
            {
                "employee": self.employee.pk,
                "title": "Invalid upload",
                "priority": LeadAssignmentBatch.Priority.NORMAL,
                "deadline": "",
                "instructions": "",
                "notes": "",
                "files": SimpleUploadedFile(
                    "not-a-pdf.pdf",
                    b"This is not a PDF",
                    content_type="application/pdf",
                ),
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Upload a valid PDF")
        self.assertFalse(LeadAssignmentBatch.objects.filter(title="Invalid upload").exists())

    def test_admin_can_replace_source_only_before_leads_are_imported(self):
        self.client.force_login(self.admin)
        assignment = LeadAssignmentBatch.objects.create(
            employee=self.employee,
            title="Replace source",
        )
        document = LeadAssignmentDocument(
            assignment=assignment,
            original_filename="original.csv",
            uploaded_by=self.admin,
        )
        document.file.save(
            "original.csv",
            SimpleUploadedFile("original.csv", b"Client,Phone\nAsha,9876543210\n"),
            save=True,
        )
        old_storage = document.file.storage
        old_name = document.file.name
        detail_url = reverse("dashboard:calling-assignment-detail", args=(assignment.pk,))

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                detail_url,
                {
                    "action": "replace_document",
                    "document": document.pk,
                    "confirm_replace_document": document.pk,
                    "replacement_file": SimpleUploadedFile(
                        "replacement.csv",
                        b"Client,Phone\nRiya,9876543211\n",
                        content_type="text/csv",
                    ),
                },
            )
        self.assertEqual(response.status_code, 302)
        document.refresh_from_db()
        self.assertEqual(document.original_filename, "replacement.csv")
        self.assertTrue(document.file.storage.exists(document.file.name))
        self.assertFalse(old_storage.exists(old_name))

        lead = self.lead
        lead.assignment = assignment
        lead.save(update_fields=["assignment"])
        response = self.client.post(
            detail_url,
            {
                "action": "replace_document",
                "document": document.pk,
                "confirm_replace_document": document.pk,
                "replacement_file": SimpleUploadedFile(
                    "blocked.csv",
                    b"Client,Phone\nMina,9876543212\n",
                    content_type="text/csv",
                ),
            },
        )
        self.assertEqual(response.status_code, 302)
        document.refresh_from_db()
        self.assertEqual(document.original_filename, "replacement.csv")

    def test_assignment_deletion_requires_no_history_or_documents(self):
        self.client.force_login(self.admin)
        assignment = LeadAssignmentBatch.objects.create(
            employee=self.employee,
            title="Delete eligible assignment",
        )
        document = LeadAssignmentDocument(
            assignment=assignment,
            original_filename="source.csv",
            uploaded_by=self.admin,
        )
        document.file.save(
            "source.csv",
            SimpleUploadedFile("source.csv", b"Client,Phone\nAsha,9876543210\n"),
            save=True,
        )
        detail_url = reverse("dashboard:calling-assignment-detail", args=(assignment.pk,))

        blocked = self.client.post(
            detail_url,
            {
                "action": "delete_assignment",
                "confirm_delete_assignment": assignment.pk,
            },
        )
        self.assertEqual(blocked.status_code, 302)
        self.assertTrue(LeadAssignmentBatch.objects.filter(pk=assignment.pk).exists())

        deleted_document = self.client.post(
            detail_url,
            {
                "action": "delete_document",
                "document": document.pk,
                "confirm_document": document.pk,
            },
        )
        self.assertEqual(deleted_document.status_code, 302)
        self.assertFalse(LeadAssignmentDocument.objects.filter(pk=document.pk).exists())

        deleted_assignment = self.client.post(
            detail_url,
            {
                "action": "delete_assignment",
                "confirm_delete_assignment": assignment.pk,
            },
        )
        self.assertEqual(deleted_assignment.status_code, 302)
        self.assertFalse(LeadAssignmentBatch.objects.filter(pk=assignment.pk).exists())

    def test_password_recovery_is_generic_and_token_link_sets_a_new_password(self):
        unknown = self.client.post(
            reverse("crm:forgot-password"),
            {"email": "not-an-executive@example.test"},
        )
        self.assertContains(unknown, "If the address matches an eligible account")
        self.assertEqual(len(mail.outbox), 0)
        response = self.client.post(
            reverse("crm:forgot-password"),
            {"email": self.employee.email},
        )
        self.assertContains(response, "If the address matches an eligible account")
        self.assertEqual(len(mail.outbox), 1)
        reset_url = next(
            line.strip()
            for line in mail.outbox[0].body.splitlines()
            if "/staff/reset/" in line
        )
        response = self.client.get(urlsplit(reset_url).path, follow=True)
        self.assertEqual(response.status_code, 200)
        form_path = response.request["PATH_INFO"]
        response = self.client.post(
            form_path,
            {
                "new_password1": "Brand-new-Unique-Password-915!",
                "new_password2": "Brand-new-Unique-Password-915!",
            },
        )
        self.assertRedirects(response, reverse("password_reset_complete"))
        self.executive_user.refresh_from_db()
        self.assertTrue(self.executive_user.check_password("Brand-new-Unique-Password-915!"))

    def test_staff_login_throttles_failed_attempts(self):
        for _ in range(5):
            self.client.post(
                reverse("crm:login"),
                {"username": "CE-001", "password": "incorrect"},
            )
        response = self.client.post(
            reverse("crm:login"),
            {"username": "CE-001", "password": "incorrect"},
        )
        self.assertContains(response, "Too many attempts", status_code=200)

    def test_executive_sees_only_assigned_leads_and_call_link_does_not_log_a_call(self):
        self.create_second_executive_and_lead()
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("crm:dashboard"))
        self.assertContains(response, "Asha Customer")
        self.assertNotContains(response, "Private Customer")
        self.assertContains(response, "tel:+919876543210")
        self.assertEqual(LeadCall.objects.count(), 0)

    def test_executive_cannot_open_another_executives_lead(self):
        _, _, another_lead = self.create_second_executive_and_lead()
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("crm:lead-call", args=(another_lead.pk,)))
        self.assertEqual(response.status_code, 404)

    def test_call_outcome_is_saved_only_after_form_submission(self):
        self.client.force_login(self.executive_user)
        self.client.get(reverse("crm:lead-call", args=(self.lead.pk,)))
        self.assertFalse(LeadCall.objects.exists())
        response = self.client.post(
            reverse("crm:lead-call", args=(self.lead.pk,)),
            {"outcome": Lead.Status.CONTACTED, "notes": "Spoke to owner", "duration_seconds": "85"},
        )
        self.assertRedirects(response, reverse("crm:dashboard"))
        call = LeadCall.objects.get()
        self.assertEqual(call.employee, self.employee)
        self.assertEqual(call.duration_seconds, 85)
        self.assertEqual(self.lead.__class__.objects.get(pk=self.lead.pk).status, Lead.Status.CONTACTED)

    def test_follow_up_metrics_track_current_schedule_not_historical_call_rows(self):
        self.client.force_login(self.executive_user)
        endpoint = reverse("crm:lead-call", args=(self.lead.pk,))
        first_followup = timezone.localtime() + timedelta(days=1)
        self.client.post(
            endpoint,
            {
                "outcome": Lead.Status.FOLLOW_UP,
                "follow_up_reason": "After review",
                "next_follow_up": first_followup.strftime("%Y-%m-%dT%H:%M"),
            },
        )
        second_followup = timezone.localtime() + timedelta(days=2)
        self.client.post(
            endpoint,
            {
                "outcome": Lead.Status.FOLLOW_UP,
                "follow_up_reason": "Second attempt",
                "next_follow_up": second_followup.strftime("%Y-%m-%dT%H:%M"),
            },
        )
        response = self.client.get(reverse("crm:dashboard"))
        self.assertEqual(response.context["pending_followups"], 1)
        self.assertEqual(len(response.context["upcoming_followups"]), 1)
        self.client.post(
            endpoint,
            {"outcome": Lead.Status.CONTACTED},
        )
        response = self.client.get(reverse("crm:dashboard"))
        self.assertEqual(response.context["pending_followups"], 0)
        self.assertEqual(LeadCall.objects.filter(lead=self.lead).count(), 3)

    def test_do_not_call_removes_dial_action_and_blocks_manual_call_page(self):
        self.client.force_login(self.executive_user)
        self.client.post(
            reverse("crm:lead-call", args=(self.lead.pk,)),
            {"outcome": Lead.Status.DO_NOT_CALL, "notes": "Asked not to be contacted"},
        )
        response = self.client.get(reverse("crm:dashboard"))
        self.assertNotContains(response, "href=\"tel:+919876543210\"")
        self.assertEqual(
            self.client.get(reverse("crm:lead-call", args=(self.lead.pk,))).status_code,
            403,
        )

    def test_lead_without_authorized_outreach_cannot_be_called(self):
        lead = Lead.objects.create(
            client_name="Unapproved Prospect",
            phone="+91 9000000012",
            assigned_employee=self.employee,
            outreach_authorized=False,
        )
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("crm:lead-call", args=(lead.pk,)))
        self.assertEqual(response.status_code, 403)
        dashboard = self.client.get(reverse("crm:dashboard"))
        self.assertNotContains(dashboard, "tel:+919000000012")

    def test_admin_can_suspend_employee_and_revoke_portal_access(self):
        self.client.force_login(self.admin)
        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee = listing.context["employees"][0]
        response = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {
                "action_token": employee.action_token,
                "action": "suspend",
            },
        )
        self.assertRedirects(response, reverse("dashboard:calling-executives"))
        self.employee.refresh_from_db()
        self.executive_user.refresh_from_db()
        self.assertEqual(self.employee.status, Employee.Status.SUSPENDED)
        self.assertFalse(self.executive_user.is_active)
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(
                employee=self.employee,
                kind=PasswordSecurityEvent.Kind.ACCOUNT_SUSPENDED,
            ).exists()
        )
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("crm:dashboard"))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(urlsplit(response.url).path, reverse("crm:login"))

    def test_admin_can_archive_restore_revoke_and_preserves_audited_employee_records(self):
        self.client.force_login(self.admin)
        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee_row = listing.context["employees"][0]

        archive = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {"action_token": employee_row.action_token, "action": "archive"},
        )
        self.assertRedirects(archive, reverse("dashboard:calling-executives"))
        self.employee.refresh_from_db()
        self.executive_user.refresh_from_db()
        self.assertEqual(self.employee.status, Employee.Status.ARCHIVED)
        self.assertFalse(self.executive_user.is_active)

        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee_row = listing.context["employees"][0]
        restore = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {"action_token": employee_row.action_token, "action": "restore"},
        )
        self.assertRedirects(restore, reverse("dashboard:calling-executives"))
        self.employee.refresh_from_db()
        self.executive_user.refresh_from_db()
        self.assertEqual(self.employee.status, Employee.Status.ACTIVE)
        self.assertTrue(self.executive_user.is_active)

        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee_row = listing.context["employees"][0]
        revoke = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {"action_token": employee_row.action_token, "action": "revoke_sessions"},
        )
        self.assertRedirects(revoke, reverse("dashboard:calling-executives"))

        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee_row = listing.context["employees"][0]
        delete = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {
                "action_token": employee_row.action_token,
                "action": "delete",
                "confirm_delete": self.employee.employee_id,
            },
        )
        self.assertRedirects(delete, reverse("dashboard:calling-executives"))
        self.assertTrue(Employee.objects.filter(pk=self.employee.pk).exists())
        self.assertTrue(
            get_user_model().objects.filter(pk=self.executive_user.pk).exists()
        )
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(employee=self.employee).exists()
        )

    def test_admin_password_reset_shows_a_fresh_one_time_temporary_credential(self):
        self.client.force_login(self.admin)
        listing = self.client.get(reverse("dashboard:calling-executives"))
        employee = listing.context["employees"][0]
        response = self.client.post(
            reverse("dashboard:calling-executive-action", args=(self.employee.pk,)),
            {
                "action_token": employee.action_token,
                "action": "reset_password",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store, private")
        temporary_password = response.context["temporary_password"]
        self.executive_user.refresh_from_db()
        self.employee.refresh_from_db()
        self.assertTrue(self.executive_user.check_password(temporary_password))
        self.assertTrue(self.employee.must_change_password)
        self.assertIsNotNone(self.employee.temporary_password_expires_at)
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(
                employee=self.employee,
                kind=PasswordSecurityEvent.Kind.PASSWORD_RESET,
            ).exists()
        )

    def test_follow_up_is_scheduled_and_notification_is_saved(self):
        future = timezone.localtime() + timedelta(days=1)
        self.client.force_login(self.executive_user)
        self.client.post(
            reverse("crm:lead-call", args=(self.lead.pk,)),
            {
                "outcome": Lead.Status.FOLLOW_UP,
                "notes": "Call after review",
                "follow_up_reason": "After review",
                "next_follow_up": future.strftime("%Y-%m-%dT%H:%M"),
            },
        )
        call = LeadCall.objects.get()
        self.assertIsNotNone(call.next_follow_up)
        self.assertTrue(
            ExecutiveNotification.objects.filter(
                employee=self.employee, title="Follow-up scheduled"
            ).exists()
        )

    def test_interested_request_enters_existing_enquiry_workflow_pending_approval(self):
        self.client.force_login(self.executive_user)
        response = self.client.post(
            reverse("crm:interest-request", args=(self.lead.pk,)),
            {
                "client_name": "Asha Customer",
                "business_name": "Asha Traders",
                "contact_number": "+91 9876543210",
                "email": "asha@example.test",
                "location": "Gwalior",
                "service": "Website Development",
                "website_type": "new",
                "estimated_budget": "25000.00",
                "required_features": "Catalog and enquiry",
                "preferred_completion_date": "",
                "project_requirements": "Build a responsive business site",
                "additional_notes": "Call after 5 PM",
            },
        )
        self.assertRedirects(response, reverse("crm:dashboard"))
        item = InterestedClientRequest.objects.get()
        self.assertEqual(item.enquiry.status, Enquiry.Status.NEW)
        self.assertEqual(item.status, InterestedClientRequest.Status.PENDING)
        self.assertIsNotNone(item.client_id)
        self.assertEqual(item.client.source, Client.Source.CALLING_EXECUTIVE)
        self.assertEqual(
            item.client.approval_status,
            Client.ApprovalStatus.PENDING,
        )
        self.assertEqual(item.enquiry.client_id, item.client_id)
        self.assertFalse(Project.objects.exists())
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                kind=CallingAdminNotification.Kind.PROJECT_REQUEST,
                record_url=reverse("dashboard:calling-client-detail", args=(item.client_id,)),
            ).exists()
        )
        self.assertEqual(
            self.client.get(reverse("dashboard:calling-clients")).status_code,
            302,
        )
        self.client.force_login(self.executive_user)
        follow_up = timezone.localtime() + timedelta(days=1)
        self.client.post(
            reverse("crm:lead-call", args=(self.lead.pk,)),
            {
                "outcome": Lead.Status.FOLLOW_UP,
                "follow_up_reason": "Discuss requirements",
                "next_follow_up": follow_up.strftime("%Y-%m-%dT%H:%M"),
            },
        )
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                kind=CallingAdminNotification.Kind.CLIENT_STATUS_CHANGED,
                record_url=reverse(
                    "dashboard:calling-client-detail",
                    args=(item.client_id,),
                ),
            ).exists()
        )

    def test_staff_client_admin_workflow_sync_archive_restore_reassign_and_safe_delete(self):
        self.client.force_login(self.executive_user)
        self.client.post(
            reverse("crm:interest-request", args=(self.lead.pk,)),
            {
                "client_name": "Asha Customer",
                "business_name": "Asha Traders",
                "contact_number": "+91 9876543210",
                "email": "asha@example.test",
                "location": "Gwalior",
                "service": "Website Development",
                "website_type": "new",
                "estimated_budget": "25000.00",
                "required_features": "Catalog and enquiry",
                "preferred_completion_date": "",
                "project_requirements": "Build a responsive business site",
                "additional_notes": "Call after 5 PM",
            },
        )
        client = Client.objects.get(email="asha@example.test")
        request_record = InterestedClientRequest.objects.get(client=client)
        self.assertEqual(Client.objects.filter(email__iexact=client.email).count(), 1)
        second_lead = Lead.objects.create(
            client_name="Asha Customer",
            business_name="Asha Traders",
            phone="+91 9876543213",
            email="asha@example.test",
            assigned_employee=self.employee,
            outreach_authorized=True,
        )
        self.client.post(
            reverse("crm:interest-request", args=(second_lead.pk,)),
            {
                "client_name": "Asha Customer",
                "business_name": "Asha Traders",
                "contact_number": "+91 9876543213",
                "email": "asha@example.test",
                "location": "Gwalior",
                "service": "Cybersecurity",
                "website_type": "other",
                "estimated_budget": "50000.00",
                "required_features": "Security review",
                "preferred_completion_date": "",
                "project_requirements": "Review application security",
                "additional_notes": "Coordinate with owner",
            },
        )
        second_request = InterestedClientRequest.objects.get(lead=second_lead)
        self.assertEqual(second_request.client_id, client.pk)
        self.assertEqual(Client.objects.filter(email__iexact=client.email).count(), 1)
        self.assertIn("Review application security", client.__class__.objects.get(pk=client.pk).requirements)
        staff_edit_url = reverse("crm:client-edit", args=(client.pk,))
        self.assertEqual(self.client.get(staff_edit_url).status_code, 200)
        staff_update = self.client.post(
            staff_edit_url,
            {
                "name": client.name,
                "company": client.company,
                "email": client.email,
                "phone": client.phone,
                "address": client.address,
                "requirements": client.requirements,
                "notes": "Employee verified the contact.",
            },
        )
        self.assertRedirects(staff_update, reverse("crm:clients"))
        client.refresh_from_db()
        self.lead.refresh_from_db()
        self.assertEqual(client.notes, "Employee verified the contact.")
        self.assertEqual(self.lead.notes, "")
        self.assertTrue(
            CallingAdminNotification.objects.filter(
                kind=CallingAdminNotification.Kind.STAFF_CLIENT_UPDATED,
                record_url=reverse("dashboard:calling-client-detail", args=(client.pk,)),
            ).exists()
        )

        limited_admin = get_user_model().objects.create_user(
            username="limited-admin",
            password="Secure-test-Password-854!",
            is_staff=True,
        )
        self.client.force_login(limited_admin)
        self.assertEqual(
            self.client.get(reverse("dashboard:calling-clients")).status_code,
            403,
        )
        self.client.force_login(self.admin)
        list_response = self.client.get(
            reverse("dashboard:calling-clients"),
            {
                "employee": self.employee.pk,
                "source": Client.Source.CALLING_EXECUTIVE,
                "status": Client.Status.PROSPECT,
                "approval": Client.ApprovalStatus.PENDING,
                "sort": "name",
            },
        )
        self.assertContains(list_response, client.client_id)
        detail_url = reverse("dashboard:calling-client-detail", args=(client.pk,))
        self.assertEqual(self.client.get(detail_url).status_code, 200)
        self.assertEqual(
            self.client.get(reverse("admin:business_client_delete", args=(client.pk,))).status_code,
            403,
        )
        saved = self.client.post(
            detail_url,
            {
                "action": "save",
                "name": "Asha Customer Updated",
                "company": "Asha Traders Updated",
                "email": "asha.updated@example.test",
                "phone": "+91 9876543212",
                "address": "Indore",
                "status": Client.Status.ACTIVE,
                "requirements": "Updated client requirements",
                "history": "Administrator review",
                "notes": "Updated shared notes",
            },
        )
        self.assertRedirects(saved, detail_url)
        client.refresh_from_db()
        request_record.refresh_from_db()
        self.lead.refresh_from_db()
        self.assertEqual(client.status, Client.Status.ACTIVE)
        self.assertEqual(request_record.client_id, client.pk)
        self.assertEqual(request_record.client_name, "Asha Customer Updated")
        self.assertEqual(self.lead.phone, "+91 9876543212")
        self.assertEqual(client.notes, "Updated shared notes")
        self.assertEqual(self.lead.notes, "")
        self.assertEqual(
            request_record.project_requirements,
            "Build a responsive business site",
        )
        request_record.enquiry.refresh_from_db()
        self.assertEqual(request_record.enquiry.full_name, "Asha Customer Updated")
        self.assertIn("Build a responsive business site", request_record.enquiry.message)

        other_user, other_employee, _ = self.create_second_executive_and_lead()
        reassigned = self.client.post(
            detail_url,
            {"action": "reassign", "employee": other_employee.pk},
        )
        self.assertRedirects(reassigned, detail_url)
        client.refresh_from_db()
        request_record.refresh_from_db()
        self.lead.refresh_from_db()
        self.assertEqual(client.created_by_employee_id, other_employee.pk)
        self.assertEqual(request_record.executive_id, other_employee.pk)
        self.assertEqual(self.lead.assigned_employee_id, other_employee.pk)
        self.assertTrue(
            LeadAssignment.objects.filter(
                lead=self.lead,
                employee=other_employee,
                assigned_by=self.admin,
            ).exists()
        )
        self.client.force_login(self.executive_user)
        self.assertEqual(
            self.client.get(
                reverse("crm:client-edit", args=(client.pk,))
            ).status_code,
            404,
        )
        self.client.force_login(other_user)
        staff_clients = self.client.get(reverse("crm:clients"))
        self.assertContains(staff_clients, "Asha Customer Updated")
        self.assertEqual(
            self.client.get(
                reverse("crm:client-edit", args=(client.pk,))
            ).status_code,
            200,
        )
        self.client.force_login(self.admin)

        archived = self.client.post(detail_url, {"action": "archive"})
        self.assertRedirects(archived, detail_url)
        client.refresh_from_db()
        self.assertEqual(client.status, Client.Status.ARCHIVED)
        self.assertEqual(client.status_before_archive, Client.Status.ACTIVE)
        restored = self.client.post(detail_url, {"action": "restore"})
        self.assertRedirects(restored, detail_url)
        client.refresh_from_db()
        self.assertEqual(client.status, Client.Status.ACTIVE)

        project = Project.objects.create(
            client=client,
            name="Protected client project",
            requirements="Keep project history",
        )
        blocked_delete = self.client.post(
            detail_url,
            {
                "action": "delete",
                "confirm_delete": client.client_id,
                "confirm_consequences": "on",
            },
        )
        self.assertRedirects(blocked_delete, detail_url)
        self.assertTrue(Client.objects.filter(pk=client.pk).exists())
        self.assertTrue(Project.objects.filter(pk=project.pk).exists())

        eligible = Client.objects.create(
            created_by_employee=self.employee,
            source=Client.Source.CALLING_EXECUTIVE,
            name="Eligible Test Client",
        )
        eligible_detail = reverse("dashboard:calling-client-detail", args=(eligible.pk,))
        deleted = self.client.post(
            eligible_detail,
            {
                "action": "delete",
                "confirm_delete": eligible.client_id,
                "confirm_consequences": "on",
            },
        )
        self.assertRedirects(deleted, reverse("dashboard:calling-clients"))
        self.assertFalse(Client.objects.filter(pk=eligible.pk).exists())

        bulk_a = Client.objects.create(
            created_by_employee=self.employee,
            source=Client.Source.CALLING_EXECUTIVE,
            name="Bulk Client A",
        )
        bulk_b = Client.objects.create(
            created_by_employee=self.employee,
            source=Client.Source.CALLING_EXECUTIVE,
            name="Bulk Client B",
        )
        bulk_url = reverse("dashboard:calling-clients-bulk")
        selection = [str(bulk_a.pk), str(bulk_b.pk)]
        bulk_archive = self.client.post(
            bulk_url,
            {"action": "archive", "selected_clients": selection},
        )
        self.assertRedirects(bulk_archive, reverse("dashboard:calling-clients"))
        self.assertEqual(
            Client.objects.filter(
                pk__in=selection,
                status=Client.Status.ARCHIVED,
            ).count(),
            2,
        )
        bulk_restore = self.client.post(
            bulk_url,
            {"action": "restore", "selected_clients": selection},
        )
        self.assertRedirects(bulk_restore, reverse("dashboard:calling-clients"))
        bulk_delete = self.client.post(
            bulk_url,
            {
                "action": "delete",
                "selected_clients": selection,
                "confirm_delete": "DELETE",
                "confirm_consequences": "on",
            },
        )
        self.assertRedirects(bulk_delete, reverse("dashboard:calling-clients"))
        self.assertFalse(Client.objects.filter(pk__in=selection).exists())
        still_eligible = Client.objects.create(
            created_by_employee=self.employee,
            source=Client.Source.CALLING_EXECUTIVE,
            name="All-or-nothing eligible",
        )
        blocked_bulk = self.client.post(
            bulk_url,
            {
                "action": "delete",
                "selected_clients": [str(still_eligible.pk), str(client.pk)],
                "confirm_delete": "DELETE",
                "confirm_consequences": "on",
            },
        )
        self.assertRedirects(blocked_bulk, reverse("dashboard:calling-clients"))
        self.assertTrue(Client.objects.filter(pk=still_eligible.pk).exists())
        self.assertTrue(Client.objects.filter(pk=client.pk).exists())

    def _submit_and_approve_request(self):
        item = InterestedClientRequest.objects.create(
            lead=self.lead,
            executive=self.employee,
            client_name="Asha Customer",
            business_name="Asha Traders",
            contact_number="+91 9876543210",
            email="asha@example.test",
            service="Website Development",
            project_requirements="Responsive website",
        )
        item.enquiry = Enquiry.objects.create(
            full_name=item.client_name,
            email=item.email,
            phone=item.contact_number,
            company=item.business_name,
            service=item.service,
            subject="Calling request",
            message=item.project_requirements,
        )
        item.save(update_fields=["enquiry", "updated_at"])
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:calling-request-review", args=(item.pk,)),
            {
                "status": InterestedClientRequest.Status.APPROVED,
                "approved_quote": "25000.00",
                "admin_notes": "Scope and quotation confirmed",
            },
        )
        self.assertRedirects(response, reverse("dashboard:calling-interested-requests"))
        return InterestedClientRequest.objects.get(pk=item.pk)

    def test_founder_approval_creates_one_client_and_one_project_and_notifies_employee(self):
        item = self._submit_and_approve_request()
        self.assertEqual(item.status, InterestedClientRequest.Status.APPROVED)
        self.assertIsNotNone(item.client_id)
        self.assertIsNotNone(item.project_id)
        self.assertEqual(Client.objects.filter(email__iexact=item.email).count(), 1)
        self.assertEqual(Project.objects.filter(source_enquiry=item.enquiry).count(), 1)
        self.assertTrue(
            ExecutiveNotification.objects.filter(
                employee=self.employee, title="Client request approved"
            ).exists(),
            list(ExecutiveNotification.objects.values_list("title", "employee_id")),
        )
        item.project.status = Project.Status.ACTIVE
        item.project.save(update_fields=["status"])
        self.assertTrue(
            ExecutiveNotification.objects.filter(
                employee=self.employee, title="Project status updated"
            ).exists()
        )
        self.client.post(
            reverse("dashboard:calling-request-review", args=(item.pk,)),
            {
                "status": InterestedClientRequest.Status.APPROVED,
                "approved_quote": "25000.00",
                "admin_notes": "Confirmed again",
            },
        )
        self.assertEqual(Client.objects.filter(email__iexact=item.email).count(), 1)
        self.assertEqual(Project.objects.filter(source_enquiry=item.enquiry).count(), 1)

    def test_commission_uses_verified_partial_payment_and_is_idempotent(self):
        item = self._submit_and_approve_request()
        invoice = Invoice.objects.create(
            number="CRM-INV-001",
            client=item.client,
            project=item.project,
            total_amount=Decimal("25000.00"),
        )
        payment = Payment.objects.create(
            invoice=invoice,
            amount=Decimal("5000.00"),
            verified=True,
            reference="BANK-001",
        )
        self.client.post(
            reverse("dashboard:calling-commissions"),
            {"action": "generate"},
        )
        self.client.post(
            reverse("dashboard:calling-commissions"),
            {"action": "generate"},
        )
        commission = ExecutiveCommission.objects.get(payment=payment)
        self.assertEqual(commission.amount, Decimal("500.00"))
        self.assertEqual(ExecutiveCommission.objects.count(), 1)
        self.client.post(
            reverse("dashboard:calling-commissions"),
            {"action": "approve", "commission_id": commission.pk},
        )
        commission.refresh_from_db()
        self.assertEqual(commission.status, ExecutiveCommission.Status.APPROVED)
        self.client.post(
            reverse("dashboard:calling-commissions"),
            {
                "action": "pay",
                "commission_id": commission.pk,
                "payment_reference": "MANUAL-TRANSFER-01",
            },
        )
        commission.refresh_from_db()
        self.assertEqual(commission.status, ExecutiveCommission.Status.PAID)
        self.assertEqual(commission.payment_reference, "MANUAL-TRANSFER-01")

    def test_unverified_payment_is_not_eligible_for_commission(self):
        item = self._submit_and_approve_request()
        invoice = Invoice.objects.create(
            number="CRM-INV-002",
            client=item.client,
            project=item.project,
            total_amount=Decimal("5000.00"),
        )
        Payment.objects.create(invoice=invoice, amount=Decimal("1000.00"), verified=False)
        self.client.post(reverse("dashboard:calling-commissions"), {"action": "generate"})
        self.assertFalse(ExecutiveCommission.objects.exists())

    def test_fixed_commission_is_not_reapplied_to_partial_payments(self):
        item = self._submit_and_approve_request()
        Invoice.objects.create(
            number="CRM-INV-FIXED",
            client=item.client,
            project=item.project,
            total_amount=Decimal("10000.00"),
        )
        invoice = Invoice.objects.get(number="CRM-INV-FIXED")
        Payment.objects.create(invoice=invoice, amount=Decimal("2500.00"), verified=True)
        Payment.objects.create(invoice=invoice, amount=Decimal("1000.00"), verified=True)
        CommissionRule.objects.create(
            name="Fixed CRM commission",
            kind=CommissionRule.Kind.FIXED,
            fixed_amount=Decimal("300.00"),
        )
        self.client.post(reverse("dashboard:calling-commissions"), {"action": "generate"})
        self.assertEqual(ExecutiveCommission.objects.count(), 1)
        self.assertEqual(ExecutiveCommission.objects.get().amount, Decimal("300.00"))

    def test_founder_can_reassign_without_losing_call_history(self):
        _, second_employee, _ = self.create_second_executive_and_lead()
        previous_call = LeadCall.objects.create(
            lead=self.lead,
            employee=self.employee,
            outcome=Lead.Status.CONTACTED,
            notes="Call before reassignment",
        )
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:calling-leads-assign"),
            {
                "executive": second_employee.pk,
                "confirm_outreach_authorized": "on",
                "lead_ids": [self.lead.pk],
            },
        )
        self.assertRedirects(response, reverse("dashboard:calling-executives"))
        self.assertEqual(Lead.objects.get(pk=self.lead.pk).assigned_employee, second_employee)
        self.assertTrue(LeadCall.objects.filter(pk=previous_call.pk).exists())
        self.assertEqual(LeadAssignment.objects.filter(lead=self.lead).count(), 1)
        self.client.force_login(second_employee.user)
        self.assertContains(self.client.get(reverse("crm:lead-call", args=(self.lead.pk,))), "Call before reassignment")

    def test_csv_import_maps_columns_and_skips_duplicate_and_invalid_rows(self):
        rows = [
            ["Prospect", "Phone", "Email"],
            ["First Lead", "+91 9000000001", "first@example.test"],
            ["Existing Lead", self.lead.phone, "duplicate@example.test"],
            ["Missing Phone", "", "invalid@example.test"],
        ]
        output = io.StringIO()
        csv.writer(output).writerows(rows)
        uploaded = SimpleUploadedFile("prospects.csv", output.getvalue().encode("utf-8"), content_type="text/csv")
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:calling-leads-import"),
            {"action": "preview", "file": uploaded},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.context["rows_json"]
        response = self.client.post(
            reverse("dashboard:calling-leads-import"),
            {
                "action": "import",
                "rows_json": payload,
                "map_client_name": "Prospect",
                "map_phone": "Phone",
                "map_email": "Email",
                "filename": "prospects.csv",
                "confirm_outreach_authorized": "on",
            },
        )
        self.assertEqual(response.context["summary"], {"created": 1, "duplicates": 1, "invalid": 1})
        self.assertTrue(Lead.objects.filter(client_name="First Lead").exists())

    def test_xlsx_import_preview_and_invalid_file_are_handled(self):
        workbook = Workbook()
        sheet = workbook.active
        sheet.append(["Client name", "Phone number", "Email"])
        sheet.append(["Excel Prospect", "+91 9000000002", "excel@example.test"])
        content = io.BytesIO()
        workbook.save(content)
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:calling-leads-import"),
            {
                "action": "preview",
                "file": SimpleUploadedFile(
                    "prospects.xlsx",
                    content.getvalue(),
                    content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                ),
            },
        )
        self.assertContains(response, "Excel Prospect")
        self.assertEqual(len(response.context["headers"]), 3)
        invalid = self.client.post(
            reverse("dashboard:calling-leads-import"),
            {
                "action": "preview",
                "file": SimpleUploadedFile("bad.xlsx", b"not a workbook"),
            },
        )
        self.assertContains(invalid, "Excel workbook could not be read.")

    def test_admin_only_report_export_sanitizes_spreadsheet_formulas(self):
        LeadCall.objects.create(
            lead=self.lead,
            employee=self.employee,
            outcome=Lead.Status.CONTACTED,
            notes="=HYPERLINK(\"https://example.test\")",
        )
        self.client.force_login(self.admin)
        response = self.client.get(
            reverse("dashboard:calling-reports-export"), {"period": "day"}
        )
        self.assertEqual(response["Content-Type"], "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        from openpyxl import load_workbook

        workbook = load_workbook(io.BytesIO(response.content), read_only=True, data_only=True)
        value = workbook.active["E2"].value
        self.assertTrue(value.startswith("'="))

    def test_admin_custom_employee_report_filters_real_calls_and_exports(self):
        LeadCall.objects.create(
            lead=self.lead,
            employee=self.employee,
            outcome=Lead.Status.CONTACTED,
            notes="Custom range report call",
        )
        self.client.force_login(self.admin)
        today = timezone.localdate().isoformat()
        response = self.client.get(
            reverse("dashboard:calling-reports"),
            {
                "period": "custom",
                "start_date": today,
                "end_date": today,
                "employee": self.employee.employee_id,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["attempted"], 1)
        export = self.client.get(
            reverse("dashboard:calling-reports-export"),
            {
                "period": "custom",
                "start_date": today,
                "end_date": today,
                "employee": self.employee.employee_id,
            },
        )
        self.assertEqual(export.status_code, 200)

    def test_regular_executive_cannot_open_founder_crm_management(self):
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("dashboard:calling-executives"))
        self.assertIn(response.status_code, (302, 403))

    def test_profile_and_password_change_keep_executive_access_scoped(self):
        self.client.force_login(self.executive_user)
        self.assertEqual(self.client.get(reverse("crm:profile")).status_code, 200)
        response = self.client.post(
            reverse("crm:profile"),
            {
                "name": "Casey Updated",
                "email": self.employee.email,
                "phone": "+91 9876543210",
                "alternate_phone": "",
                "date_of_birth": "1995-04-15",
                "address": "10 Example Street",
                "city": "Gwalior",
                "state": "Madhya Pradesh",
                "postal_code": "474001",
                "emergency_contact": "",
                "profile_picture": self.valid_png(),
            },
        )
        self.assertRedirects(response, reverse("crm:dashboard"))
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.name, "Casey Updated")
        self.assertTrue(self.employee.profile_completed)
        self.assertTrue(self.employee.profile_picture)
        response = self.client.post(
            reverse("crm:change-password"),
            {
                "old_password": "Secure-test-Password-851!",
                "new_password1": "Brand-new-Unique-Password-915!",
                "new_password2": "Brand-new-Unique-Password-915!",
            },
        )
        self.assertRedirects(response, reverse("crm:dashboard"))
        self.executive_user.refresh_from_db()
        self.assertTrue(self.executive_user.check_password("Brand-new-Unique-Password-915!"))
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.password_change_count, 1)
        self.assertIsNotNone(self.employee.last_password_change_at)
        self.assertTrue(
            PasswordSecurityEvent.objects.filter(
                employee=self.employee,
                kind=PasswordSecurityEvent.Kind.PASSWORD_CHANGED,
            ).exists()
        )
        self.employee.profile_picture.delete(save=False)

    def test_missing_profile_photos_use_authorized_fallback_avatar(self):
        staff_photo_url = reverse("crm:profile-photo")
        admin_photo_url = reverse(
            "dashboard:calling-executive-photo",
            args=(self.employee.pk,),
        )

        self.client.force_login(self.executive_user)
        response = self.client.get(staff_photo_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Content-Type"], "image/svg+xml")
        self.assertIn(b"Default employee avatar", response.content)

        self.employee.profile_picture.name = "profiles/missing-profile.upload"
        self.employee.save(update_fields=["profile_picture"])
        response = self.client.get(staff_photo_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Default employee avatar", response.content)

        self.client.force_login(self.admin)
        response = self.client.get(admin_photo_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Default employee avatar", response.content)

        self.client.logout()
        self.assertEqual(self.client.get(admin_photo_url).status_code, 302)

    @override_settings(PROFILE_PHOTO_STORAGE_CONFIGURED=False)
    def test_profile_photo_upload_is_rejected_without_persistent_storage(self):
        self.client.force_login(self.executive_user)
        response = self.client.post(
            reverse("crm:profile"),
            {
                "name": self.employee.name,
                "email": self.employee.email,
                "phone": self.employee.phone,
                "alternate_phone": "",
                "date_of_birth": "1995-04-15",
                "address": "10 Example Street",
                "city": "Gwalior",
                "state": "Madhya Pradesh",
                "postal_code": "474001",
                "emergency_contact": "",
                "profile_picture": self.valid_png(),
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "persistent private storage is configured")
        self.employee.refresh_from_db()
        self.assertFalse(self.employee.profile_picture)

    def test_founder_can_create_project_from_project_add_route_without_server_error(self):
        client = Client.objects.create(
            name="Project Route Client",
            email="project-route@example.test",
        )
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:project-add"),
            {
                "client": client.pk,
                "name": "Project Creation Regression",
                "service_category": Project.ServiceCategory.WEBSITE_DEVELOPMENT,
                "status": Project.Status.PLANNED,
                "progress": "0",
            },
        )
        project = Project.objects.get(name="Project Creation Regression")
        self.assertRedirects(
            response,
            reverse("dashboard:project-detail", args=(project.pk,)),
        )
        self.assertTrue(project.project_code)
