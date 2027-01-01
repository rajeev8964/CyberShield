import json
import logging
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend

from .email_status import resend_api_key_is_configured


logger = logging.getLogger(__name__)
RESEND_EMAILS_URL = "https://api.resend.com/emails"


class EmailDeliveryError(RuntimeError):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class ResendEmailBackend(BaseEmailBackend):
    def send_messages(self, email_messages):
        messages = list(email_messages)
        if not messages:
            return 0
        if (
            not resend_api_key_is_configured()
            or not settings.EMAIL_SENDER_CONFIGURED
            or not settings.DEFAULT_FROM_EMAIL.strip()
        ):
            raise EmailDeliveryError("Resend email delivery is not configured.")

        sent = 0
        opener = build_opener(_NoRedirectHandler())
        for message in messages:
            payload = self._payload(message)
            request = Request(
                RESEND_EMAILS_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {settings.RESEND_API_KEY}",
                    "Content-Type": "application/json",
                    "User-Agent": "CyberShield-Transactional-Mail/1.0",
                },
                method="POST",
            )
            try:
                with opener.open(request, timeout=10) as response:
                    if not 200 <= response.status < 300:
                        self._delivery_failed(
                            f"HTTP {response.status}",
                            status_code=response.status,
                        )
                        continue
                    message.provider_message_id = self._message_id(response)
            except HTTPError as exc:
                self._delivery_failed(
                    f"HTTP {exc.code} ({self._error_category(exc)})",
                    status_code=exc.code,
                )
                continue
            except OSError as exc:
                self._delivery_failed(type(exc).__name__)
                continue
            sent += 1
        return sent

    @staticmethod
    def _error_category(response):
        # Log only known provider categories; never log raw response or OTP.
        try:
            payload = json.loads(response.read(8192).decode("utf-8"))
            name = payload.get("name") if isinstance(payload, dict) else None
            allowed = {
                "validation_error", "restricted_api_key", "invalid_api_key",
                "missing_api_key", "invalid_from_address", "invalid_parameter",
                "rate_limit_exceeded", "daily_quota_exceeded", "monthly_quota_exceeded",
                "application_error", "internal_server_error",
            }
            return name if isinstance(name, str) and name in allowed else "unknown_provider_error"
        except (AttributeError, OSError, TypeError, UnicodeDecodeError, ValueError):
            return "non_json_response"

    @staticmethod
    def _message_id(response):
        try:
            body = response.read(16_384)
            payload = json.loads(body.decode("utf-8"))
        except (AttributeError, OSError, TypeError, UnicodeDecodeError, ValueError):
            return None
        message_id = payload.get("id") if isinstance(payload, dict) else None
        if (
            isinstance(message_id, str)
            and 0 < len(message_id) <= 255
            and message_id.isascii()
            and message_id.isprintable()
        ):
            return message_id
        return None

    def _payload(self, message):
        if message.attachments:
            raise EmailDeliveryError(
                "The Resend backend does not support email attachments."
            )
        if not message.to:
            raise EmailDeliveryError("Resend requires at least one recipient.")

        payload = {
            "from": message.from_email or settings.DEFAULT_FROM_EMAIL,
            "to": list(message.to),
            "subject": message.subject,
        }
        if getattr(message, "cc", None):
            payload["cc"] = list(message.cc)
        if getattr(message, "bcc", None):
            payload["bcc"] = list(message.bcc)
        if getattr(message, "reply_to", None):
            payload["reply_to"] = list(message.reply_to)

        text_content = message.body if message.content_subtype == "plain" else None
        html_content = message.body if message.content_subtype == "html" else None
        for content, mimetype in getattr(message, "alternatives", ()):
            if mimetype == "text/plain":
                text_content = content
            elif mimetype == "text/html":
                html_content = content
        if text_content is not None:
            payload["text"] = text_content
        if html_content is not None:
            payload["html"] = html_content
        if text_content is None and html_content is None:
            raise EmailDeliveryError("Resend requires a text or HTML email body.")
        return payload

    def _delivery_failed(self, reason, status_code=None):
        logger.error("Resend email delivery failed (%s).", reason)
        if not self.fail_silently:
            raise EmailDeliveryError(
                f"Resend email delivery failed ({reason}).",
                status_code=status_code,
            )
