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

from .models import (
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
    LeadCall,
    Payment,
    Project,
)


@override_settings(EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend")
class CallingExecutiveCRMTests(TestCase):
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
        )
        lead = Lead.objects.create(
            client_name="Private Customer",
            phone="9876543211",
            assigned_employee=employee,
        )
        return user, employee, lead

    def test_staff_login_accepts_employee_id_and_email_without_admin_access(self):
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
        self.assertRedirects(response, reverse("crm:dashboard"))

    def test_founder_creates_non_admin_executive_and_sends_password_setup_invitation(self):
        self.client.force_login(self.admin)
        response = self.client.post(
            reverse("dashboard:calling-executive-add"),
            {
                "employee_id": "CE-003",
                "name": "Invited Executive",
                "email": "invited@example.test",
                "phone": "+91 9876543212",
                "joined_at": "",
                "calling_target": "30",
                "commission_rate": "7.50",
                "status": Employee.Status.ACTIVE,
            },
        )
        self.assertRedirects(response, reverse("dashboard:calling-executives"))
        user = get_user_model().objects.get(username="CE-003")
        employee = Employee.objects.get(employee_id="CE-003")
        self.assertEqual(employee.user, user)
        self.assertTrue(user.has_usable_password())
        self.assertFalse(user.check_password("CE-003"))
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("/staff/reset/", mail.outbox[0].body)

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
                "next_follow_up": first_followup.strftime("%Y-%m-%dT%H:%M"),
            },
        )
        second_followup = timezone.localtime() + timedelta(days=2)
        self.client.post(
            endpoint,
            {
                "outcome": Lead.Status.FOLLOW_UP,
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

    def test_follow_up_is_scheduled_and_notification_is_saved(self):
        future = timezone.localtime() + timedelta(days=1)
        self.client.force_login(self.executive_user)
        self.client.post(
            reverse("crm:lead-call", args=(self.lead.pk,)),
            {
                "outcome": Lead.Status.FOLLOW_UP,
                "notes": "Call after review",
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
        self.assertFalse(Project.objects.exists())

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
            {"executive": second_employee.pk, "lead_ids": [self.lead.pk]},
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

    def test_regular_executive_cannot_open_founder_crm_management(self):
        self.client.force_login(self.executive_user)
        response = self.client.get(reverse("dashboard:calling-executives"))
        self.assertIn(response.status_code, (302, 403))

    def test_profile_and_password_change_keep_executive_access_scoped(self):
        self.client.force_login(self.executive_user)
        self.assertEqual(self.client.get(reverse("crm:profile")).status_code, 200)
        invalid = self.client.post(
            reverse("crm:profile"),
            {
                "action": "password",
                "old_password": "wrong-password",
                "new_password1": "Brand-new-Unique-Password-915!",
                "new_password2": "Brand-new-Unique-Password-915!",
            },
        )
        self.assertEqual(invalid.status_code, 200)
        response = self.client.post(
            reverse("crm:profile"),
            {
                "action": "profile",
                "name": "Casey Updated",
                "email": self.employee.email,
                "phone": "+91 9876543210",
            },
        )
        self.assertRedirects(response, reverse("crm:profile"))
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.name, "Casey Updated")
        response = self.client.post(
            reverse("crm:profile"),
            {
                "action": "password",
                "old_password": "Secure-test-Password-851!",
                "new_password1": "Brand-new-Unique-Password-915!",
                "new_password2": "Brand-new-Unique-Password-915!",
            },
        )
        self.assertRedirects(response, reverse("crm:profile"))
        self.executive_user.refresh_from_db()
        self.assertTrue(self.executive_user.check_password("Brand-new-Unique-Password-915!"))
