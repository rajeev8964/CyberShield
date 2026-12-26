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
& '..\.venv\Scripts\python.exe' manage.py create_owner
& '..\.venv\Scripts\python.exe' manage.py create_admin_account
```

`create_owner` creates only `rathorrajeev089@gmail.com`; it prompts for the initial password twice without echoing it. Use a unique password. Django validates and hashes it. There is no public admin registration.

`create_admin_account` creates only the authorized `rriscrazy@gmail.com` staff account, stores the name and Founder & CEO title, and never promotes an existing non-staff account. Enter the initial password privately at its hidden terminal prompts. It grants staff access, not superuser privileges or additional model permissions. If the account already exists, the command makes no changes.

Start the website and backend together:

```powershell
& '..\.venv\Scripts\python.exe' manage.py runserver 127.0.0.1:8000
```

Alternatively, double-click `start_server.bat` after installing dependencies and creating the owner. It runs migrations, then starts Django.

- Website: <http://127.0.0.1:8000/>
- Contact page: <http://127.0.0.1:8000/contact/>
- Admin login: <http://127.0.0.1:8000/admin/login/>
- Admin dashboard: <http://127.0.0.1:8000/admin/>

`/admin/login` redirects to the slash-terminated login route. The dashboard requires an active staff account. Django Admin provides Users, Groups, standard permissions, password changes, CSRF protection, secure password hashing, and session logout.

## Database and private files

By default, local development stores:

- SQLite database: `%LOCALAPPDATA%\CyberShield\cybershield.sqlite3`
- Persistent development `SECRET_KEY`: `%LOCALAPPDATA%\CyberShield\django-secret.key`
- Private PDFs and resumes: `%LOCALAPPDATA%\CyberShield\private\`

These are outside the public web directory. Override paths with `CYBERSHIELD_DATA_DIR` or `CYBERSHIELD_DATABASE` in the process environment. Never place the private directory under a static or public media root.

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

- Clients, projects, tasks, employees, assignments, and archival.
- Enquiries, generated references, status, assignment, search/filter, and CSV export.
- Consultations (pending until an administrator confirms), callbacks, and support tickets/replies.
- Invoices, manually recorded payments, expenses, balances, and revenue reports. No online payment processing is connected.
- Security audit tracking and severity/remediation status.
- Private PDF reports, project documents, and resumes. Files are stored outside the website root and downloads require an authenticated staff session.
- Internship applications, service directory, pricing records, blog drafts, portfolio, case studies, FAQs, legal pages, company profile, and SEO records.
- Admin model changes and login/logout activity are logged. Django Groups and per-model permissions provide the role/permission foundation.

The existing service directory is seeded from the current public page, and the Contact page reads active service options from Django. The Contact form now submits to a CSRF-protected endpoint, validates server-side, rate-limits submissions, prevents retries with an idempotency key, creates database records and admin notifications, and leaves consultations pending confirmation. Security audit requests require a target URL and authorization; no security testing is triggered.

## Password recovery and email

The admin login and password recovery pages use a shared responsive Cyber Shield design, with a system-aware light/dark mode toggle, accessible password visibility controls, reduced-motion support, and no browser storage of credentials or reset tokens. The login has a "Remember Me" option; unchecked sessions expire when the browser closes. Login attempts and password-reset requests are rate limited.

Password reset uses Django's single-use token flow and the configured password validators. Only active staff accounts with usable passwords are eligible; confirmation links are also rejected for accounts that are inactive or no longer staff. New passwords must be at least 12 characters and include uppercase and lowercase letters, a number, and a special character; Django also rejects common passwords. A successful reset invalidates existing authenticated sessions and previously issued reset tokens and is recorded in the existing admin activity log. Token lifetime defaults to 15 minutes and can be changed with `PASSWORD_RESET_TIMEOUT` (seconds).

Reset requests always return the same confirmation page whether or not an administrator account matches. The page does not claim that a message was delivered. In local `DEBUG` mode, the default console backend writes matching reset instructions to the server terminal; no external email is sent. In production, the default backend is SMTP, never console. Missing provider configuration is reported as pending; provider failures are logged without recipient addresses, reset links, or credentials and do not produce a success-shaped delivery claim.

For Gmail SMTP, set `EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend`, `EMAIL_HOST=smtp.gmail.com`, `EMAIL_PORT=587`, `EMAIL_USE_TLS=true`, `EMAIL_HOST_USER` to the authorized sender, `EMAIL_HOST_PASSWORD` to a Google App Password, and `DEFAULT_FROM_EMAIL` to a verified sender address. Never use the normal Gmail password.

For Resend over HTTPS, verify a sending domain with Resend, then set `EMAIL_BACKEND=admin_security.email_backend.ResendEmailBackend`, `RESEND_API_KEY` as a secret, and `DEFAULT_FROM_EMAIL` to an address on that verified domain. The built-in backend uses the Resend HTTPS API without an added dependency and rejects redirects, attachments, non-2xx responses, and transport failures. The password reset page catches only its sanitized delivery error to preserve the same public response for unknown addresses; the server logs the provider status/type without secrets or reset tokens.

The Render Blueprint selects Resend and declares `RESEND_API_KEY` and `DEFAULT_FROM_EMAIL` as manual secret/environment values; complete both in the Render service's **Environment** settings. For Gmail SMTP instead, change `EMAIL_BACKEND` to `django.core.mail.backends.smtp.EmailBackend` and provide the Gmail values above. Mark `RESEND_API_KEY` or `EMAIL_HOST_PASSWORD` secret and never commit it. Set `PASSWORD_RESET_TIMEOUT=900`. `EMAIL_BACKEND` takes precedence; `DJANGO_EMAIL_BACKEND` remains a legacy alias. An unset API key or sender leaves recovery pending and sends nothing. Reset links use the validated request host and HTTPS proxy settings, so the public Render/custom domain must be configured and HTTPS-enabled. The `.env.example` contains no credentials; Django does not read a `.env` file automatically.

## Render deployment

The Git repository root is the parent folder `CyberShield company`; the Django application root is the `CyberShield` subfolder. `manage.py` and `requirements.txt` are tracked in Git under `CyberShield/`. In Render, set **Root Directory** to `CyberShield` (not `.`) so both files are in the build working directory. The Blueprint at the repository root, `render.yaml`, sets this automatically.

For an existing Render web service, use these values:

- Root Directory: `CyberShield`
- Build Command: `pip install -r requirements.txt && python manage.py collectstatic --no-input`
- Start Command: `python manage.py migrate --noinput && exec gunicorn cybershield_site.wsgi:application --bind 0.0.0.0:$PORT --workers 1 --access-logfile - --error-logfile -`
- Health Check Path: `/`

The `.python-version` file pins Python 3.14.10. The Render configuration sets `DJANGO_DEBUG=false`, generates `DJANGO_SECRET_KEY` in Render, and uses `RENDER_EXTERNAL_HOSTNAME` to allow the service's exact Render hostname and corresponding HTTPS CSRF origin. Set `DJANGO_ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` in Render for any custom domains. Django trusts `X-Forwarded-Proto: https` from the Render TLS proxy, enabling secure redirects and secure session/CSRF cookies.

The Blueprint uses a single paid web instance with a 1 GB persistent disk mounted at `/var/data`. `CYBERSHIELD_DATA_DIR=/var/data` places both `cybershield.sqlite3` and private uploaded files on that disk. Render free web services do not support persistent disks; do not remove the disk or use an ephemeral filesystem for production records. A disk is attached to one instance, so do not scale this SQLite deployment to multiple instances. Disk-backed deploys have a short interruption while Render replaces the single instance. Monitor disk usage and increase its size before it fills. Applying the Blueprint provisions paid resources; confirm the current Render pricing before applying it.

The start command applies Django migrations after Render mounts `/var/data`, then starts Gunicorn only if migrations succeed. Render disks are unavailable to build and pre-deploy commands, so migrations must run in the start command for this SQLite configuration. These migrations are additive; they do not reset or delete records. The Render disk starts empty and **does not automatically contain the local** `%LOCALAPPDATA%\CyberShield\cybershield.sqlite3` **database or private files**. Before sending production traffic, make a verified backup and perform a controlled, private transfer/restore of any existing local records and files to `/var/data`; keep rollback copies and verify record counts before opening the service. Never add the database, customer export, private files, or secret key to Git. If the persistent database is new and empty, run `python manage.py create_owner` from the Render Shell after the first successful migration; if restoring an existing database, do not create a duplicate owner.

When configuring an existing service manually, do not create a second Render service unnecessarily. If using the root `render.yaml` as a Blueprint for an existing service, make its `name` match the existing Render service before syncing.

## Production requirements

Do not use `runserver` in production. The Render configuration uses Gunicorn, WhiteNoise, a persistent data directory, generated secret, production HTTPS settings, and safe schema migrations. Configure SMTP only with verified provider credentials if password-reset and enquiry email delivery is required. Do not enable HSTS preload without confirming the production domain and all subdomains are HTTPS-only.

## Integrations not configured

- Two-factor authentication is not implemented.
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

The tests cover owner initialization and password hashing, login/session/logout, reset tokens, lockout, CSRF, contact persistence/idempotency, audit authorization, pending meetings, support ticket creation, service directory data, private report access, and real dashboard finance counts.
