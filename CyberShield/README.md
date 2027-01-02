# Cyber Shield local website and admin

The public pages remain static HTML. Django serves those files and provides the real, session-authenticated admin at `/admin/`. The project snapshot originally had no server-side admin, API, or business database. The Django admin and business tables are new; migrations are additive and do not delete existing records.

## Windows local setup

Open PowerShell:

```powershell
Set-Location 'C:\Users\Rajeev\Desktop\CyberShield company\CyberShield'

# Only if the existing parent virtual environment is absent:
py -3 -m venv ..\.venv

& '..\.venv\Scripts\python.exe' -m pip install -r requirements.txt
& '..\.venv\Scripts\python.exe' manage.py migrate
```

Do not run account-creation commands against an existing database. The compatibility commands `create_owner` and `create_admin_account` only verify/provision the configured founder account; they do not create accounts or change passwords. Both are dry-run by default; pass `--apply` only after verifying the exact account against the intended database and obtaining owner approval.

To provision the verified existing founder account as a Django superuser, use either compatibility command or the explicit command. They match the configured founder email and full name; by default they are dry runs:

```powershell
& '..\.venv\Scripts\python.exe' manage.py create_admin_account
& '..\.venv\Scripts\python.exe' manage.py create_admin_account --apply
```

The commands require exactly one account with the configured founder email and full name; the dry run reports the actual stored username. They never create an account, change a password, or edit profile data. An applied privilege change is recorded in the application activity log. Review the dry-run identity result and obtain owner approval before using `--apply`.

Django Groups and model permissions are the configurable role system. Additive migrations create empty starter groups (Project Manager, Developer, Security Tester, Team Manager, Finance Manager, Digital Marketing Manager, Staff, Read-Only User, and Admin); a Super Admin configures each group's permissions in **Admin → Groups**. Starter groups deliberately receive no permissions automatically. Only superusers can administer user accounts, groups, or permissions. The admin prevents demotion, suspension, or deletion of the last active superuser.

Start the website and backend together:

```powershell
& '..\.venv\Scripts\python.exe' manage.py runserver 127.0.0.1:8000
```

Alternatively, double-click `start_server.bat` after installing dependencies and creating the owner. It runs migrations, then starts Django.

- Website: <http://127.0.0.1:8000/>
- Contact page: <http://127.0.0.1:8000/contact/>
- Admin login: <http://127.0.0.1:8000/admin/login/>
- Admin dashboard: <http://127.0.0.1:8000/admin/>

`/admin/login` redirects to the slash-terminated login route. Successful username/password authentication goes directly to the branded dashboard at `/admin/`; `/admin/dashboard/` redirects there for compatibility. Login throttling, password hashing, secure sessions, CSRF, HTTPS/cookie protections, authorization, and the last-superuser guard remain enabled. MFA enrollment and OTP challenges are retired from the normal login flow.

Existing TOTP enrollment records are not deleted by schema migrations. To inspect and revoke only those records, use the command's dry run first:

```powershell
& '..\.venv\Scripts\python.exe' manage.py revoke_totp_devices
& '..\.venv\Scripts\python.exe' manage.py revoke_totp_devices --apply
```

The apply operation deletes only Django OTP TOTP device records and adds an audit entry; it does not delete users, passwords, security-policy settings, or business data. Back up the target database and obtain owner approval before running it against production. The Django OTP app remains installed to support this controlled cleanup; no OTP enrollment or verification screen is available.

## Database and private files

By default, local development stores:

- SQLite database: `%LOCALAPPDATA%\CyberShield\cybershield.sqlite3`
- Persistent development `SECRET_KEY`: `%LOCALAPPDATA%\CyberShield\django-secret.key`
- Private PDFs and resumes: `%LOCALAPPDATA%\CyberShield\private\`

These are outside the public web directory. Override paths with `CYBERSHIELD_DATA_DIR` or `CYBERSHIELD_DATABASE` in the process environment. Never place the private directory under a static or public media root.

If `DATABASE_URL` is set, Django selects PostgreSQL instead of SQLite; the URL is read only from the process environment and must be treated as a secret. It does not import, copy, or migrate any SQLite records. If unset, local `DEBUG` development continues using SQLite; non-debug production startup now fails closed rather than silently using an ephemeral database.

### Backup and restore

Stop the server before making a filesystem copy. For a consistent SQLite backup while the server is running, use SQLite's backup API:

```powershell
$db = Join-Path $env:LOCALAPPDATA 'CyberShield\cybershield.sqlite3'
$backupDir = Join-Path $env:LOCALAPPDATA 'CyberShield\backups'
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
$backup = Join-Path $backupDir ('cybershield-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.sqlite3')
if (Test-Path $backup) { throw "Backup already exists: $backup" }
& '..\.venv\Scripts\python.exe' -c "import sqlite3,sys; source=sqlite3.connect(sys.argv[1]); target=sqlite3.connect(sys.argv[2]); source.backup(target); target.close(); source.close()" $db $backup
```

Back up the matching `%LOCALAPPDATA%\CyberShield\private\` directory as well. To restore, stop Django, preserve the current database and private directory as a rollback copy, restore the selected backup, then run `manage.py migrate`. Never reset or delete the database to resolve a migration issue.

## Admin capabilities

The dashboard derives counts and revenue from stored rows; an empty database shows zero/no-data states rather than fabricated statistics.

- The Founder Control Center adds permission-scoped search, pending-record notifications, existing-route quick actions, and responsive yearly analytics for revenue, expenses, profit, projects, clients, enquiries, and requests. Dark/light theme preference is stored in the browser. Chart.js 4.4.9 is served locally with its MIT license; dashboard charts do not depend on a CDN.
- Clients, projects, tasks, employees, assignments, and archival.
- Enquiries, generated references, status, assignment, search/filter, and CSV export.
- Consultations (pending until an administrator confirms), callbacks, and support tickets/replies.
- Invoices, manually recorded payments, expenses, balances, and revenue reports. No online payment processing is connected.
- Security audit tracking and severity/remediation status.
- Private PDF reports, project documents, and resumes. Files are stored outside the website root and downloads require an authenticated staff session.
- Internship applications, service directory, pricing records, blog drafts, portfolio, case studies, FAQs, legal pages, company profile, and SEO records.
- Admin model changes, successful/failed login attempts, role/user changes, and security policy changes are logged. Audit entries cannot be edited or deleted through Django Admin.
- Legacy authenticator device secrets may remain in the database until `revoke_totp_devices --apply` is run after backup and approval; protect database access and backups as sensitive authentication material.

The existing service directory is seeded from the current public page, and the Contact page reads active service options from Django. The Contact form now submits to a CSRF-protected endpoint, validates server-side, rate-limits submissions, prevents retries with an idempotency key, creates database records and admin notifications, and leaves consultations pending confirmation. Security audit requests require a target URL and authorization; no security testing is triggered.

## Calling Executive CRM

Staff Login is linked from the public header and footer at `/staff/login/`. Only authorized administrators can create calling executive accounts from **Founder Control Center → Calling CRM → Calling executives**. Creation assigns a permanent `CS-CE-####` employee ID and generates a temporary password (or accepts an administrator-provided temporary password). The password is shown once in a no-store response, is never saved in plaintext, expires after 24 hours, and must be changed on first login. Staff login accepts the employee ID only; public registration and email/mobile login are disabled. Staff users are non-staff, non-superuser accounts without Django admin permissions.

After changing the temporary password, an employee must complete their profile with contact information. A profile photograph is optional and never blocks dashboard access. Employee ID, role, joining date, commission, and status are not employee-editable. The employee portal includes assigned leads, call history, follow-ups, interested-client requests, commissions, notifications, profile, and password-change pages. Suspended and archived accounts are deactivated; archiving preserves assignments and historical records. Employee password and access history is available in **Calling CRM → Password security**; in-portal administrator alerts are under **Calling CRM → Calling CRM notifications**. Staff password recovery is at `/staff/forgot-password/` and uses the verified work email on the employee profile. Login failures are throttled by account and IP using the database-backed admin throttle table. Logout is a CSRF-protected POST.

Profile photographs support Cloudinary or private S3-compatible object storage. Cloudinary: set `CLOUDINARY_URL` or all of `CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`, and `CLOUDINARY_API_SECRET`. AWS S3: set `AWS_STORAGE_BUCKET_NAME`, `AWS_ACCESS_KEY_ID`, and `AWS_SECRET_ACCESS_KEY`; region is optional for AWS. Cloudflare R2: use an R2 bucket with public access disabled, create a scoped S3 token, and set those same three variables plus `AWS_S3_ENDPOINT_URL=https://<account-id>.r2.cloudflarestorage.com` and `AWS_S3_REGION_NAME=auto`. Keep credentials in Render Environment secrets, never in Git. Custom S3 endpoints must use HTTPS and specify a region. The Render blueprint leaves these values for secure/manual configuration; `/tmp/cybershield` and other OS temporary directories are ephemeral and are rejected as persistent storage. For an explicit paid Render disk, set `CYBERSHIELD_PERSISTENT_DATA_DIR=/var/data/cybershield` only after attaching and verifying the mount; this repository does not provision paid infrastructure. After configuring R2, run `python manage.py verify_r2_storage` in the deployed service shell to verify a unique private test object's upload, read, and delete operations. The command prints no credentials and refuses non-R2 endpoints or incomplete settings. Profile uploads are disabled unless persistent storage is configured. Missing original photos display a bundled default avatar; employees can upload again after storage is ready. Uploads accept real JPEG, PNG, or WebP content and reject files above 5 MB. Profile and admin photo responses require an authorized staff session.

Direct employee lead assignments accept multiple private PDF, `.xlsx`, or UTF-8 CSV documents (20 MB per file, 50 MB combined by default; configurable with `CALLING_ASSIGNMENT_MAX_FILE_BYTES` and `CALLING_ASSIGNMENT_MAX_TOTAL_BYTES`). Assignment documents use an explicitly configured persistent disk or private S3-compatible storage; production uploads are disabled when neither is configured. For R2, provide the bucket, scoped access key and secret, HTTPS endpoint, and `auto` region in Render Environment before enabling uploads; do not make the bucket public. Spreadsheet leads stay uncallable until an administrator previews the worksheet, maps columns, and confirms outreach authorization. The parser supports worksheet selection, duplicate checking, phone validation, and invalid-row reporting. PDF text extraction is a review aid; contacts are never imported from PDF text automatically. OCR and antivirus scanning are not configured. Employees can preview and download only documents belonging to their own assignment.

Administrators can upload `.csv` or `.xlsx` lead files (5 MB maximum, 500 rows, 30 columns), map columns after preview, and download an `.xlsx` template. Lead IDs from the source file are retained separately from generated Cyber Shield lead IDs. Duplicate phone, email, and provided source IDs are skipped; invalid rows are reported. Leads may be assigned or reassigned individually or in bulk. Assignment events and call history are retained through reassignment.

Executives see only currently assigned leads, call records, reminders, notifications, and commission totals tied to their own Employee record. The `tel:` link only opens the device dialer; calls count in the CRM after the employee returns and submits an outcome. Do-not-call records have no dial link and cannot be opened for call logging. Interested-client submissions immediately create or reuse one shared Client record and link the requirements request and Enquiry to it. The request remains pending for project approval; administrator approval records the quotation and creates or reuses the Project without recording a payment.

The **Calling CRM → Staff-generated clients** section provides searchable, filterable, sortable, paginated shared client records with responsible employee, source, status, approval state, requirements, requests, calls, and follow-ups. Administrators can edit, reassign, archive, restore, or bulk-process these records. Permanent deletion requires explicit confirmation and is blocked when projects or invoices protect the record; linked request and enquiry history is retained. Employee edits are restricted to permitted contact and requirements fields. Employee accounts, audit/security history, projects, invoices, and payments are protected from direct deletion; archive or audited correction is preferred for historical records. Client edits synchronize linked request, lead, and enquiry contact fields, and in-app notices link to the affected client record.

Client payments are ineligible for commissions until an administrator verifies the Payment in Django Admin. The commission calculator uses active percentage/fixed rules (or the executive's configured percentage when no active rule exists), records percentage commissions per verified payment/partial payment, and applies a fixed rule once per project. Commission approvals and paid status are manual; no money is transferred. Calling reports and Excel exports are restricted to CRM administrators; exported spreadsheet text is escaped against formula injection.

The additive CRM schema is in business migrations `0011`–`0019`. This introduces executive targets/rates and profiles, permanent IDs, password-security events, authorized-outreach flags, lead import history, assignment history, call logs, interested-client requests, assignment batches and private documents, notifications, scoped commission rules/statuses, and explicit payment verification metadata. Legacy payments default to unverified, so an administrator must review and verify eligible records before calculating commissions. Leads require explicit authorization confirmation before import, and employees cannot call unauthorized or opted-out records. Run the CRM tests against Django's isolated test database with:

```powershell
python manage.py test business.test_crm
```

## Password recovery and email

The admin recovery flow is email OTP only: `/admin/password_reset/` displays the configured recovery address in masked form, sends a six-digit code to that fixed address, verifies it on the website, then allows a new password. No account email input, password-reset link, SMS, or WhatsApp recovery route is provided. The configured username ordinarily selects the existing active staff superuser; the login email may differ from the recovery address. For legacy configuration where the username setting equals the recovery email but the stored login username differs, recovery resolves only a single unique email match; conflicting or duplicate accounts fail closed. A successful OTP verifies the configured recovery address for security notifications without changing the admin's username, login email, password, or permissions.

OTP codes are generated with the system cryptographic random source, keyed-hashed in the database with `OTP_HASH_SECRET`, expire after five minutes, have a 60-second resend cooldown, and are single-use with at most five guesses. Challenges, short-lived reset authorizations, and account/IP throttles are stored server-side in the database. The reset authorization is never put in a URL or response. Recovery visits clean up expired challenge and grant records after a seven-day troubleshooting retention period; Resend message IDs are retained on their challenge rows during that period. Passwords must be at least 12 characters and pass Django's configured validators. A successful reset records an audit event and invalidates existing authenticated sessions. The recovery page and email do not expose the OTP in logs or responses.

Set `ADMIN_RECOVERY_EMAIL` to the owner's verified address, `ADMIN_RECOVERY_USERNAME` to the exact username of the existing authorized admin, and `OTP_HASH_SECRET` to a cryptographically generated value of at least 32 printable ASCII characters with at least 16 distinct characters. The runtime validates these minimum properties but cannot prove a secret's entropy; keep its value only in the hosting provider's secret environment. Also set `OTP_EXPIRY_SECONDS=300`, `OTP_RESEND_COOLDOWN_SECONDS=60`, `OTP_MAX_ATTEMPTS=5`, and `PASSWORD_RESET_TOKEN_EXPIRY_SECONDS=300`. The last setting controls only the internal reset authorization lifetime; no reset link is sent. Do not put secret values in Git or `.env.example`.

Signed-in staff can change their password from Admin Settings at `/admin/password_change/`. The form verifies the current password, applies the same server-side password rules, and rate-limits incorrect current-password attempts by account and IP. A successful update signs out all active admin sessions, records an activity event, and attempts a security notification to the verified recovery address. The completion page distinguishes provider acceptance from actual inbox delivery. If that address is not verified or email delivery is unavailable, the password change still succeeds and the completion page reports that no notification was sent.

For Resend over HTTPS, set `EMAIL_BACKEND=admin_security.email_backend.ResendEmailBackend`, `RESEND_API_KEY` as a secret, `EMAIL_FROM`, and `EMAIL_FROM_NAME=Cyber Shield Security`. The API key must be a non-empty printable ASCII token with no whitespace; Resend validates whether that key is authorized when the API call is made. Resend restricts `onboarding@resend.dev` to the Resend account's verified test recipient. Its use is disabled unless `RESEND_TEST_RECIPIENT` exactly matches `ADMIN_RECOVERY_EMAIL`; set that value only after confirming the address is permitted in the Resend account. Otherwise, verify a sender domain in Resend and use an `EMAIL_FROM` address on that domain. The built-in backend uses the Resend HTTPS API without an added dependency, stores accepted message IDs with recovery challenges, and rejects redirects, attachments, non-2xx responses, and transport failures. Test the configured provider with `python manage.py send_resend_test_email --to rriscrazy@gmail.com`; the command reports provider acceptance, so confirm inbox receipt separately. Console, local-memory, and dummy backends are not accepted for OTP recovery. Provider failures are logged without recipient addresses, OTPs, passwords, API keys, or response bodies.

The Render Blueprint sets `ADMIN_RECOVERY_USERNAME=rrisrazy@gmail.com` and the authorized recovery address as `ADMIN_RECOVERY_EMAIL=rriscrazy@gmail.com`. Confirm that this username exactly matches the existing account in the production database before syncing the Blueprint. It leaves `RESEND_TEST_RECIPIENT` blank by default; set it only if Resend confirms that exact recipient is allowed, or use a sender on a verified domain. Set `RESEND_API_KEY` and `OTP_HASH_SECRET` as secrets in Render's **Environment** settings. `EMAIL_BACKEND` takes precedence; `DJANGO_EMAIL_BACKEND` remains a legacy alias. The `.env.example` contains placeholders only; Django does not read a `.env` file automatically.

The Render startup command runs migrations and starts Gunicorn. It does not create accounts, grant model permissions, or promote an account to superuser. Provision or elevate a production account only as a separate, controlled operation after owner approval, identity verification, and a verified backup against the intended production database. Run `create_admin_account` without `--apply` first, then use `--apply` only after approval. Never add account or privilege provisioning to unattended deployment startup.

## Render deployment

The Git repository root is the parent folder `CyberShield company`; the Django application root is the `CyberShield` subfolder. `manage.py` and `requirements.txt` are tracked in Git under `CyberShield/`. In Render, set **Root Directory** to `CyberShield` (not `.`) so both files are in the build working directory. The Blueprint at the repository root, `render.yaml`, sets this automatically.

For an existing Render web service, use these values:

- Root Directory: `CyberShield`
- Build Command: `pip install -r requirements.txt && python manage.py collectstatic --no-input`
- Start Command: `python manage.py migrate --noinput && exec gunicorn cybershield_site.wsgi:application --bind 0.0.0.0:$PORT --workers 1 --access-logfile - --error-logfile -`
- Health Check Path: `/`

The `.python-version` file pins Python 3.14.10. The Render configuration sets `DJANGO_DEBUG=false`, generates `DJANGO_SECRET_KEY` in Render, and uses `RENDER_EXTERNAL_HOSTNAME` to allow the service's exact Render hostname and corresponding HTTPS CSRF origin. Set `DJANGO_ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` in Render for any custom domains. Django trusts `X-Forwarded-Proto: https` from the Render TLS proxy, enabling secure redirects and secure session/CSRF cookies.

The checked-in `render.yaml` selects the **free** web plan and sets `CYBERSHIELD_DATA_DIR=/tmp/cybershield`, which is ephemeral. It now requires `DATABASE_URL` in Render's environment, and production Django startup refuses to fall back to SQLite when it is missing. The Blueprint does not provision a PostgreSQL database; the owner must configure an approved persistent PostgreSQL service before deploy/startup can succeed.

The Django settings use PostgreSQL from `DATABASE_URL`; in local debug mode only, SQLite remains the fallback. Configure `DATABASE_URL` only in an explicitly approved staging/production environment after preparing and verifying a backup. In non-debug mode, PostgreSQL connections require SSL. `dj-database-url` and Psycopg are included for this backend. No database URL, production connection, or migration is configured or executed by this repository change.

PostgreSQL only changes the relational database. It does not make `CYBERSHIELD_DATA_DIR` or private uploads persistent; the current Render value `/tmp/cybershield` remains ephemeral. Configure and verify approved persistent private-file storage separately before relying on uploaded security reports, project documents, or resumes in production.

### Safe SQLite-to-PostgreSQL preparation

Do not point a live service at a new or empty PostgreSQL database. The application startup command runs `migrate` against the configured database, but schema migration alone does not copy SQLite data or private uploaded files. The following controlled sequence is required before switching:

1. Obtain owner approval for any paid PostgreSQL service and create an isolated staging environment; do not activate paid Render resources as part of this code change.
2. Freeze writes to the source during the final snapshot. Use SQLite's backup API (see [Backup and restore](#backup-and-restore)); run `PRAGMA quick_check`, retain the source database unchanged, and separately back up the matching private-file directory.
3. Capture per-model and relationship counts from the source snapshot. Restore the snapshot into a disposable staging copy and exercise the complete data-transfer procedure there first; preserve primary keys, foreign keys, groups, permissions, and uploaded-file paths.
4. Create an empty staging PostgreSQL database, set its `DATABASE_URL` only in staging, and run the project's additive Django migrations. Transfer data and private files using a tested, non-destructive procedure; do not use `flush`, `reset_db`, or an unverified fixture import.
5. Compare model/table counts, key relationships, owner identity and permissions, private-file checks, login, and representative CRUD operations between the staged source and PostgreSQL copy. Keep the original SQLite snapshot and private files as rollback material.
6. Only after owner sign-off, schedule a write freeze, take a final verified source backup, repeat the tested transfer, switch the production `DATABASE_URL`, and validate the deployed database before reopening writes. If any count or integrity check differs, stop and roll back; do not delete or overwrite the source.

This repository does **not** contain an automated SQLite-to-PostgreSQL data copier, and no PostgreSQL server was available for an end-to-end migration test. The actual data-transfer procedure, production database connectivity, persistence, and production record counts remain unverified. Keep the current database unchanged until those checks can be completed in staging.

When configuring an existing service manually, do not create a second Render service unnecessarily. If using the root `render.yaml` as a Blueprint for an existing service, make its `name` match the existing Render service before syncing.

## Production requirements

Do not use `runserver` in production. The Render configuration uses Gunicorn, WhiteNoise, a generated secret, production HTTPS settings, and safe schema migrations. Production requires persistent database configuration and verified file storage; `/tmp/cybershield` remains ephemeral for private uploads. Configure SMTP only with verified provider credentials if password-reset and enquiry email delivery is required. Do not enable HSTS preload without confirming the production domain and all subdomains are HTTPS-only.

## Integrations not configured

- Session inventory/remote revocation, hardware security keys, backup scheduling, per-IP administrative allowlists, and custom approve/export/archive permission workflows are not implemented. Django model permissions and role groups cover standard view/add/change/delete operations.
- Google Search Console, Google Analytics, and Bing Webmaster APIs are not connected.
- SEO/content/pricing records are admin-managed data but are not published into the current static HTML; changes do not silently alter public content.
- SMTP is pending provider credentials; contact submissions are saved even when email delivery is unavailable.
- Live chat, customer portal access, automatic support/project/payment emails, and online payment processing are not connected.
- The dashboard handles manual internship application records; there is no public application upload endpoint.

## Validation

Run focused backend tests:

```powershell
& '..\.venv\Scripts\python.exe' manage.py test admin_security business
```

The tests cover owner provisioning dry-run/apply and identity checks, password preservation, last-superuser protection, user/group authorization, password-only admin login, TOTP retirement, configurable session/lockout/password controls, audit immutability, email OTP expiry/attempts/cooldown and single-use reset authorization, CSRF, contact persistence/idempotency, private report access, and dashboard data.
