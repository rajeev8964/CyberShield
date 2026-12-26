# Changelog

## Owner permissions, dashboard, and database readiness

- Added a dry-run-first, idempotent `grant_owner_permissions` command that verifies the Founder & CEO account, grants existing business-model view/add/change permissions, withholds delete and user/group administration permissions, and does not grant superuser status.
- Reworked the Django admin navigation and shared administration shell with permission-filtered model links, responsive sidebar behavior, global search, notifications, profile/password actions, secure logout, theme controls, and reduced-motion support.
- Added date-filtered database-backed charts for revenue/expenses, client growth, project completion, enquiry conversion, payment status, service demand, support tickets, and security-report severity; added accessible empty states and database/deployment diagnostics.
- Added optional `DATABASE_URL` PostgreSQL settings while preserving SQLite when the variable is absent, plus Psycopg and URL-parser dependencies.
- Corrected deployment documentation to reflect the checked-in free Render configuration and its ephemeral SQLite directory; documented staged migration safeguards and explicitly left production PostgreSQL provisioning/data migration unperformed.
- Updated the local verified owner account's group permissions only; production records and permissions were not changed.

## Admin dashboard overview

- Redesigned the Django admin overview with responsive metric cards, grouped links to existing business modules, global search, company/founder branding, and a live-site shortcut.
- Added database-derived revenue/expense trends, service demand, employee workload, security-report severity, migration status, and recent activity panels.
- Limited dashboard metrics, search results, and module links to the signed-in user's existing model permissions; no accounts or permissions were changed.
- Kept unconfigured integrations, email delivery verification, backups, and storage status explicitly pending or unavailable rather than showing fabricated success.
- No database schema, public pages, login/recovery pages, or business records were changed.

## Admin account and recovery hardening

- Added an interactive `create_admin_account` command for `rriscrazy@gmail.com`; it validates a privately entered password, creates an active staff-only account, and records Rajeev Rathour's Founder & CEO title without promoting existing accounts.
- Restricted password reset email eligibility and reset-link confirmation to active staff accounts, kept generic confirmations and throttling, and recorded successful resets in the existing admin activity log.
- Set the default reset-token lifetime to 15 minutes, added a dependency-free Resend HTTPS email backend, and ensured delivery errors do not reveal account existence or claim a successful send.

## Admin authentication experience and recovery

- Added a standalone Cyber Shield admin login and shared authentication-page theme without changing the business dashboard or public pages.
- Added responsive dark/light mode controls, a password visibility toggle, remember-me session expiry, loading feedback, accessible focus states, and reduced-motion support.
- Reworked password recovery pages and added branded HTML and plain-text reset email templates using the validated request domain and configurable token lifetime.
- Added password-reset throttling, explicit pending/console/SMTP delivery messaging, and stronger server-side password complexity checks.
- Added checks that new passwords differ from the current password and rely on Django's single-use token and session invalidation behavior.

## Django admin and business dashboard

- Added a Django backend to serve the existing static public pages and provide real server-side admin authentication at `/admin/login/` and a protected dashboard at `/admin/`.
- Added interactive owner-account initialization for `rathorrajeev089@gmail.com`; passwords are validated and hashed by Django. Added sessions/logout, one-hour emailed password reset tokens, CSRF, permission groups, and database-backed login throttling.
- Added additive migrations and persistent models/admin management for clients, projects/tasks, employees, enquiries, consultations, callbacks, support tickets/replies, invoices/payments/expenses, security reports, project documents, internships, notifications, and website content/SEO records.
- Added a responsive overview with database-derived counts and revenue, admin navigation, activity records, searchable/filterable CRUD, and CSV export. No sample customer or financial records are inserted.
- Seeded the service directory from the existing public website catalog. Updated the existing Contact page form integration to retrieve active services and save validated enquiries through the CSRF-protected backend, without redesigning the form.
- Added enquiry references, idempotent submissions, rate limiting, privacy-consent checks, pending meeting requests, authorization declarations for security audit requests, and admin notifications. Audit requests record details only; they never start testing.
- Stored private PDF documents outside public web paths and restricted their downloads to authenticated staff.
- Added Windows startup instructions, environment variable template, ignore rules, and documentation for backups and restoration.

## Explicitly not connected

- Two-factor authentication, external Search Console/Analytics/Bing APIs, public CMS or SEO publishing, live chat, client portal, automated support/project/payment emails, and online payment processing remain unimplemented.
- SMTP delivery requires the owner to configure a verified provider. Local reset emails are written to the server terminal.
- The production domain has not been deployed or validated; local Django `runserver` is for development only.

## Render deployment configuration

- Corrected the documented Render root directory to the repository's `CyberShield` application subfolder; `manage.py` and `requirements.txt` are already tracked there.
- Added Gunicorn and WhiteNoise while retaining Django, a Python 3.14.10 pin, WhiteNoise static storage, HTTPS proxy handling, and exact-host Render `ALLOWED_HOSTS`/CSRF origin support.
- Added a root-level Render Blueprint with `collectstatic`, startup additive migrations after the disk is mounted, the existing WSGI entry point, and persistent `/var/data` storage for SQLite and private uploads.
- Existing local data is not automatically transferred to Render; the README requires a verified private restore before live traffic and cautions against overwriting populated production data.
