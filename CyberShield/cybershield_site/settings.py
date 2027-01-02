import os
import secrets
import tempfile
from email.utils import formataddr
from pathlib import Path
from urllib.parse import urlparse

from django.core.exceptions import ImproperlyConfigured

from admin_security.founder_identity import FOUNDER_USERNAME


BASE_DIR = Path(__file__).resolve().parent.parent
DEBUG = os.environ.get("DJANGO_DEBUG", "true").strip().lower() == "true"
NEW_YEAR_POPUP_ENABLED = os.environ.get(
    "NEW_YEAR_POPUP_ENABLED", "true"
).strip().lower() == "true"
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")
persistent_data_dir = os.environ.get("CYBERSHIELD_PERSISTENT_DATA_DIR", "").strip()
private_file_root = os.environ.get("CYBERSHIELD_PRIVATE_FILE_ROOT", "").strip()
CYBERSHIELD_PERSISTENT_DATA_DIR = persistent_data_dir
CYBERSHIELD_PRIVATE_FILE_ROOT = private_file_root


def _is_persistent_file_root(value):
    if not value:
        return False
    candidate = Path(value).resolve()
    temporary_roots = {
        Path(tempfile.gettempdir()).resolve(),
        Path("/tmp").resolve(),
        Path("/var/tmp").resolve(),
        Path("/dev/shm").resolve(),
    }
    return not any(
        candidate == root or root in candidate.parents
        for root in temporary_roots
    )


CYBERSHIELD_PERSISTENT_STORAGE_CONFIGURED = any(
    _is_persistent_file_root(path)
    for path in (persistent_data_dir, private_file_root)
)
data_dir = Path(
    os.environ.get(
        "CYBERSHIELD_DATA_DIR",
        Path(os.environ.get("LOCALAPPDATA", Path.home())) / "CyberShield",
    )
)
# Render's ephemeral data directory may not exist on a fresh instance.
# Create it before SQLite or private file storage attempts to use it.
data_dir.mkdir(parents=True, exist_ok=True)
PRIVATE_FILE_ROOT = (
    Path(private_file_root)
    if private_file_root
    else Path(persistent_data_dir) / "private"
    if persistent_data_dir
    else data_dir / "private"
)
PRIVATE_FILE_ROOT.mkdir(parents=True, exist_ok=True)
cloudinary_configured = bool(
    os.environ.get("CLOUDINARY_URL", "").strip()
    or (
        os.environ.get("CLOUDINARY_CLOUD_NAME", "").strip()
        and os.environ.get("CLOUDINARY_API_KEY", "").strip()
        and os.environ.get("CLOUDINARY_API_SECRET", "").strip()
    )
)


def _s3_storage_is_configured(environment):
    if not all(
        environment.get(key, "").strip()
        for key in (
            "AWS_STORAGE_BUCKET_NAME",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
        )
    ):
        return False

    endpoint = environment.get("AWS_S3_ENDPOINT_URL", "").strip()
    if not endpoint:
        return True

    parsed_endpoint = urlparse(endpoint)
    return bool(
        environment.get("AWS_S3_REGION_NAME", "").strip()
        and parsed_endpoint.scheme == "https"
        and parsed_endpoint.netloc
    )


aws_configured = _s3_storage_is_configured(os.environ)
AWS_S3_STORAGE_CONFIGURED = aws_configured
PROFILE_PHOTO_STORAGE_CONFIGURED = bool(
    DEBUG or CYBERSHIELD_PERSISTENT_STORAGE_CONFIGURED or cloudinary_configured or aws_configured
)
CLOUDINARY_URL = os.environ.get("CLOUDINARY_URL", "").strip()
CLOUDINARY_CLOUD_NAME = os.environ.get("CLOUDINARY_CLOUD_NAME", "").strip()
CLOUDINARY_API_KEY = os.environ.get("CLOUDINARY_API_KEY", "").strip()
CLOUDINARY_API_SECRET = os.environ.get("CLOUDINARY_API_SECRET", "").strip()
CLOUDINARY_STORAGE = {
    "cloud_name": CLOUDINARY_CLOUD_NAME,
    "api_key": CLOUDINARY_API_KEY,
    "api_secret": CLOUDINARY_API_SECRET,
}
AWS_STORAGE_BUCKET_NAME = os.environ.get("AWS_STORAGE_BUCKET_NAME", "").strip()
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
AWS_S3_REGION_NAME = os.environ.get("AWS_S3_REGION_NAME", "").strip()
AWS_S3_ENDPOINT_URL = os.environ.get("AWS_S3_ENDPOINT_URL", "").strip()
AWS_S3_SIGNATURE_VERSION = "s3v4"
AWS_DEFAULT_ACL = None
AWS_S3_FILE_OVERWRITE = False
AWS_QUERYSTRING_AUTH = True
CALLING_ASSIGNMENT_MAX_FILE_BYTES = int(
    os.environ.get("CALLING_ASSIGNMENT_MAX_FILE_BYTES", str(20 * 1024 * 1024))
)
CALLING_ASSIGNMENT_MAX_TOTAL_BYTES = int(
    os.environ.get("CALLING_ASSIGNMENT_MAX_TOTAL_BYTES", str(50 * 1024 * 1024))
)
if CALLING_ASSIGNMENT_MAX_FILE_BYTES < 1 or CALLING_ASSIGNMENT_MAX_TOTAL_BYTES < 1:
    raise ImproperlyConfigured("Calling assignment upload limits must be positive byte counts.")
CALLING_ASSIGNMENT_STORAGE_CONFIGURED = bool(
    DEBUG or CYBERSHIELD_PERSISTENT_STORAGE_CONFIGURED or aws_configured
)
CALLING_ASSIGNMENT_STORAGE_ERROR = (
    "Private persistent document storage is not configured. For Cloudflare R2, set "
    "AWS_STORAGE_BUCKET_NAME, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, "
    "AWS_S3_ENDPOINT_URL, and AWS_S3_REGION_NAME=auto in Render Environment; "
    "or use complete AWS S3 credentials or an attached, verified persistent disk. "
    "The /tmp data directory is not persistent."
)

if not SECRET_KEY and DEBUG:
    secret_file = data_dir / "django-secret.key"
    try:
        with secret_file.open("x", encoding="ascii") as key_file:
            key_file.write(secrets.token_urlsafe(64))
    except FileExistsError:
        pass
    SECRET_KEY = secret_file.read_text(encoding="ascii").strip()
if not SECRET_KEY:
    raise ImproperlyConfigured(
        "Set DJANGO_SECRET_KEY before starting Cyber Shield. "
        "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(64))\""
    )

ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get("DJANGO_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",")
    if host.strip()
]
render_hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
if render_hostname and render_hostname not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append(render_hostname)

CSRF_TRUSTED_ORIGINS = [
    origin.strip()
    for origin in os.environ.get("CSRF_TRUSTED_ORIGINS", "").split(",")
    if origin.strip()
]
render_origin = f"https://{render_hostname}" if render_hostname else ""
if render_origin and render_origin not in CSRF_TRUSTED_ORIGINS:
    CSRF_TRUSTED_ORIGINS.append(render_origin)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "cloudinary_storage",
    "cloudinary",
    "django_otp",
    "django_otp.plugins.otp_totp",
    "admin_security.apps.AdminSecurityConfig",
    "business.apps.BusinessConfig",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "cybershield_site.middleware.NonPublicRobotsMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "admin_security.middleware.AdminSessionPolicyMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
if not DEBUG:
    MIDDLEWARE.insert(1, "whitenoise.middleware.WhiteNoiseMiddleware")

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
        },
    },
    "loggers": {
        "django.request": {
            "handlers": ["console"],
            "level": "ERROR",
            "propagate": False,
        },
    },
}

ROOT_URLCONF = "cybershield_site.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "business.context_processors.admin_navigation",
            ],
        },
    },
]

WSGI_APPLICATION = "cybershield_site.wsgi.application"
ASGI_APPLICATION = "cybershield_site.asgi.application"

database_url = os.environ.get("DATABASE_URL", "").strip()
if database_url:
    import dj_database_url

    DATABASES = {
        "default": dj_database_url.parse(
            database_url,
            conn_max_age=600,
            conn_health_checks=True,
            ssl_require=not DEBUG,
        )
    }
else:
    if not DEBUG:
        raise ImproperlyConfigured(
            "Set DATABASE_URL to a persistent production database. "
            "SQLite on Render's ephemeral filesystem can lose admin accounts."
        )
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": os.environ.get("CYBERSHIELD_DATABASE", str(data_dir / "cybershield.sqlite3")),
            "OPTIONS": {"timeout": 20},
        }
    }

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "admin_security.validators.PasswordComplexityValidator"},
]
ADMIN_RECOVERY_EMAIL = os.environ.get("ADMIN_RECOVERY_EMAIL", "").strip()
ADMIN_RECOVERY_USERNAME = os.environ.get(
    "ADMIN_RECOVERY_USERNAME",
    FOUNDER_USERNAME,
).strip()
OTP_HASH_SECRET = os.environ.get("OTP_HASH_SECRET", "").strip()
OTP_EXPIRY_SECONDS = int(os.environ.get("OTP_EXPIRY_SECONDS", "300"))
OTP_RESEND_COOLDOWN_SECONDS = int(
    os.environ.get("OTP_RESEND_COOLDOWN_SECONDS", "60")
)
OTP_MAX_ATTEMPTS = int(os.environ.get("OTP_MAX_ATTEMPTS", "5"))
PASSWORD_RESET_TOKEN_EXPIRY_SECONDS = int(
    os.environ.get("PASSWORD_RESET_TOKEN_EXPIRY_SECONDS", "300")
)
if not 1 <= OTP_EXPIRY_SECONDS <= 300:
    raise ImproperlyConfigured("OTP_EXPIRY_SECONDS must be between 1 and 300.")
if OTP_RESEND_COOLDOWN_SECONDS < 60:
    raise ImproperlyConfigured("OTP_RESEND_COOLDOWN_SECONDS must be at least 60.")
if not 1 <= OTP_MAX_ATTEMPTS <= 5:
    raise ImproperlyConfigured("OTP_MAX_ATTEMPTS must be between 1 and 5.")
if not 1 <= PASSWORD_RESET_TOKEN_EXPIRY_SECONDS <= 300:
    raise ImproperlyConfigured(
        "PASSWORD_RESET_TOKEN_EXPIRY_SECONDS must be between 1 and 300."
    )

LANGUAGE_CODE = "en-us"
TIME_ZONE = "Asia/Kolkata"
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "collected-static"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": (
            "whitenoise.storage.CompressedManifestStaticFilesStorage"
            if not DEBUG
            else "django.contrib.staticfiles.storage.StaticFilesStorage"
        ),
    },
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "/admin/login/"
LOGIN_REDIRECT_URL = "/admin/"
SESSION_COOKIE_AGE = int(os.environ.get("SESSION_COOKIE_AGE", "1800"))
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
EMAIL_BACKEND = (
    os.environ.get("EMAIL_BACKEND", "").strip()
    or os.environ.get("DJANGO_EMAIL_BACKEND", "").strip()
    or (
        "django.core.mail.backends.console.EmailBackend"
        if DEBUG
        else "django.core.mail.backends.smtp.EmailBackend"
    )
)
EMAIL_HOST = os.environ.get("EMAIL_HOST", "")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = os.environ.get("EMAIL_USE_TLS", "true").strip().lower() == "true"
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
RESEND_TEST_RECIPIENT = os.environ.get("RESEND_TEST_RECIPIENT", "").strip()
EMAIL_FROM = os.environ.get("EMAIL_FROM", "").strip()
EMAIL_FROM_NAME = os.environ.get(
    "EMAIL_FROM_NAME", "Cyber Shield Security"
).strip()
EMAIL_CUSTOM_BACKEND_CONFIGURED = (
    os.environ.get("EMAIL_CUSTOM_BACKEND_CONFIGURED", "false").strip().lower() == "true"
)
DEFAULT_FROM_EMAIL = (
    formataddr((EMAIL_FROM_NAME, EMAIL_FROM))
    if EMAIL_FROM
    else os.environ.get("DEFAULT_FROM_EMAIL", "Cyber Shield <admin@localhost>")
)
EMAIL_SENDER_CONFIGURED = bool(
    EMAIL_FROM or os.environ.get("DEFAULT_FROM_EMAIL", "").strip()
)

SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = not DEBUG
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SECURE_SSL_REDIRECT = not DEBUG
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https") if not DEBUG else None
SECURE_HSTS_SECONDS = 0 if DEBUG else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_HSTS_PRELOAD = not DEBUG
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
