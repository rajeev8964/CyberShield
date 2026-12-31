# Cyber Shield Website Audit Report

**Audit date:** 2026-12-31  
**Scope:** Repository-visible Django application, public pages, admin login and permission setup, the independent New Year popup, GitHub Actions configuration, and Render Blueprint.  
**Overall status:** Local checks pass after fixes. Production readiness is conditional: the current Render configuration stores SQLite data in an ephemeral directory, and live production settings/logs were not available for verification.

## Executive summary

- **7 confirmed issues identified:** 6 fixed; 1 remains blocked on an infrastructure decision.
- **Severity:** 0 critical, 2 high, 3 medium, 2 low. Severity describes the issue at discovery, even when now fixed.
- No confirmed security vulnerabilities were found in the repository review. This is not a guarantee that the application is vulnerability-free.
- No production deployment, external service, persistent database, or real client data was accessed or changed.

## Security review findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| — | — | — | — | No confirmed vulnerabilities in the reviewed repository scope. Production configuration and live service behavior were not reviewed. | — |

Security checks included a read-only review of the Django application and configuration, regression tests for authentication and authorization behavior, a dependency vulnerability scan, and deployment-mode Django checks. No destructive tests, external-target scans, or production login attempts were performed.

## Issues identified and disposition

| # | Severity | Root cause and impact | Disposition |
|---|----------|----------------------|-------------|
| 1 | 🟠 HIGH | Legacy admin bootstrap behavior could create another account or leave an existing staff founder without superuser permissions. | **Fixed in code.** `create_admin_account` and `create_owner` now verify and provision only the configured existing founder, are dry-run by default, preserve the password, and never create accounts. Production identity and flags remain unverified. |
| 2 | 🟠 HIGH | Render is configured for the free plan and points `CYBERSHIELD_DATA_DIR` at `/tmp/cybershield`; SQLite data there is not durable across instance replacement/restarts. | **Open; approval required.** Use a managed database or a supported persistent disk before storing production records. No paid resource or database was provisioned. |
| 3 | 🟡 MEDIUM | Existing staff accounts could remain limited because the legacy bootstrap did not promote an existing account to superuser. | **Fixed in code.** A verified active Django superuser receives all registered admin model permissions through Django authorization; privilege provisioning is a separate, explicit operation and is not part of unattended startup. Production verification remains outstanding. |
| 4 | 🟡 MEDIUM | Large PNG assets increased initial image transfer size. | **Fixed.** The homepage now uses WebP equivalents: `shield.png` (1,636,280 bytes) to `shield.webp` (95,252 bytes), and `rajeev-rathour.png` (1,869,556 bytes) to `rajeev-rathour.webp` (58,470 bytes). Original PNGs remain available. |
| 5 | 🟡 MEDIUM | Admin and API responses did not consistently instruct crawlers not to index them. | **Fixed.** Middleware adds `X-Robots-Tag: noindex, nofollow, noarchive` to `/admin` and `/api/` responses; public homepage responses remain indexable. |
| 6 | ⚪ LOW | Public pages lacked complete canonical/social metadata and homepage organization structured data. | **Fixed.** Added page metadata, canonical URLs, Open Graph/Twitter fields, and Organization JSON-LD. |
| 7 | ⚪ LOW | A pre-existing password-reset test fixture no longer matched its corresponding test after local changes, leaving the full suite failing. | **Fixed.** The fixture value is centralized and the test uses it consistently; existing local edits were preserved. |

### Remaining non-issue limitations

- The contact page’s Live Chat control clearly reports that live chat is pending integration; no chat provider or support system was supplied.
- Email delivery was not tested against a live provider. Render must have its required email secrets and a verified sender configured.
- The popup expiry uses the visitor’s browser clock; clock skew can affect the exact client-side cutoff.

## Verification results

| Check | Result | Evidence / limits |
|------|--------|-------------------|
| Django automated suite | **PASS** | `manage.py test --verbosity 1`: 64 tests passed. Uses Django’s isolated test database. |
| Django production checks | **PASS** | `manage.py check --deploy` with `DJANGO_DEBUG=false` and a temporary generated key: no issues reported. |
| Dependency audit | **PASS** | `pip-audit -r requirements.txt`: no known vulnerabilities in declared dependencies at audit time. |
| Static collection | **PASS** | `collectstatic --dry-run --noinput`: 11 files would be copied; 126 were already unmodified. No production collection was run. |
| Patch hygiene | **PASS** | `git diff --check` completed without errors. |
| Render startup simulation | **PASS** | In an isolated temporary SQLite directory, migrations, non-interactive account creation, and permission provisioning completed. The created account was staff but not superuser; the group had no delete permissions. |
| Render Blueprint | **PASS, configuration-only** | YAML parsed; root directory, `main` branch, `/` health check, migration/bootstrap/startup commands, and required admin-password secret were present. This does not verify a live Render build or deployment. |
| Public HTTP smoke checks | **PASS** | Local homepage, contact page, `robots.txt`, `sitemap.xml`, admin login page, and services API returned expected success responses. Optimized image routes returned WebP content with caching headers. |
| Admin login interaction | **PASS, limited browser smoke** | At 390px viewport, password reveal/hide toggled the input and accessible button label; no horizontal overflow. No credentials were submitted. |
| Popup behavior | **PASS, local checks** | Verified optional enabled/disabled loading, missing module/assets fallback, January 8, 2027 00:00 IST cutoff, one-per-session behavior, load-event delay, close controls, reduced motion, responsive centering, and folder-removal fallback. |
| GitHub Actions | **Configuration present; remote run not verified** | `.github/workflows/django-tests.yml` targets `main` and runs Django checks/tests on Python 3.14. No GitHub Actions run was triggered or inspected. |

A preliminary test invocation with `DJANGO_DEBUG=false` produced HTTPS-redirect status mismatches because Django’s production redirect behavior was enabled against the local HTTP test client. The suite was then run under the normal local test setting and passed all 64 tests; the production configuration check was run separately with debug disabled and passed.

Browser smoke testing found no application JavaScript exceptions or failed asset requests on the checked pages. One intentionally requested nonexistent URL returned 404 and generated the expected browser network error; it was a deliberate negative-path probe, not a broken application link.

## Django, admin, and form coverage

The test suite exercises authentication and password reset, authorization boundaries, business-dashboard CRUD and permissions, public enquiry/contact/feedback flows, CSRF, rate limiting, upload validation, idempotency, and the popup/indexing/image regression cases. Tests use an isolated database and safe test fixtures; they do not submit real customer information to the development database.

The temporary Render bootstrap check confirmed that the generated account is staff but not superuser, and that the provisioned group has no delete permissions. A full authenticated browser walkthrough of every dashboard page and a live email-delivery test were not performed.

## Popup verification

The popup remains in `CyberShield/static/new-year-2027/` with its own CSS, JavaScript, and README. The optional Django loader checks the setting, expiry time, and module assets before injecting references. Missing files leave the homepage available without the popup. The browser check measured the requested delay after the window load event and checked desktop, tablet, and mobile-sized viewports, session behavior, keyboard/outside/close-button interactions, and reduced-motion behavior.

The popup module files were already present in the worktree before this audit; they were verified rather than duplicated or mixed into the main site styles/scripts. See [the module README](./CyberShield/static/new-year-2027/README.md) for enable/disable/removal instructions.

## Performance, SEO, and responsive checks

- WebP delivery reduced the two referenced image payloads by approximately 94% and 97%; original PNG files were retained.
- Browser smoke checks covered the homepage, contact page, and admin login on desktop/mobile-sized viewports. No horizontal overflow was observed in the checked layouts.
- Canonical, description, Open Graph/Twitter, and organization metadata were checked on the public homepage/contact page. Sitemap and robots endpoints responded successfully.
- Private admin and API responses carry no-index headers. Public homepage responses do not.
- No Lighthouse run, Core Web Vitals field data, representative production load test, full cross-browser matrix, or CDN/cache validation was available. Performance conclusions are limited to asset sizes and local browser smoke checks.

## GitHub and Render readiness

- Local branch: `main`, tracking `origin/main`; the worktree contains changes and was not clean before the audit. Existing user changes were preserved.
- Render Blueprint points at `CyberShield`, branch `main`, and runs migrations before Gunicorn; it does not provision accounts or permissions.
- `DJANGO_SECRET_KEY` is generated by Render configuration; email provider secrets must be set as deployment secrets. The obsolete admin-password bootstrap variable was removed.
- **Deployment blocker:** SQLite data is configured under `/tmp/cybershield` on a free Render service. Treat that data as ephemeral. A persistent PostgreSQL service or supported persistent storage requires an explicit infrastructure/cost decision.
- No `git push`, production deployment, database migration against production, or Render log inspection was performed.

## Files changed by the audit

- `CyberShield/.env.example`
- `CyberShield/README.md`
- `CyberShield/admin_security/management/commands/create_admin_account.py`
- `CyberShield/admin_security/tests.py`
- `CyberShield/contact.html`
- `CyberShield/cybershield_site/middleware.py` (new)
- `CyberShield/cybershield_site/settings.py`
- `CyberShield/cybershield_site/tests.py`
- `CyberShield/cybershield_site/urls.py`
- `CyberShield/index.html`
- `CyberShield/rajeev-rathour.webp` (new)
- `CyberShield/shield.webp` (new)
- `render.yaml`
- `WEBSITE_AUDIT_REPORT.md` (this report)

Several tracked files were already modified before the audit began. The list above identifies files touched during the audit; it is not permission to discard earlier changes.

## Rollback guidance

1. Review `git diff` for each listed file and preserve any pre-existing hunks.
2. Revert only the audit-specific hunks using the editor or Git’s selected-hunk revert. Do **not** run `git restore .`, reset the branch, or replace whole files that contained pre-existing edits.
3. If reverting the WebP change, restore the homepage references to the original PNGs before removing the two new WebP files.
4. If reverting crawler headers, remove the middleware registration and its regression tests together.
5. Do not remove the Render bootstrap secret/permission setup independently of its startup commands; doing so can make a fresh non-interactive deployment fail.
6. This report can be removed independently. Do not treat rollback as approval to delete production data or alter Render resources.
