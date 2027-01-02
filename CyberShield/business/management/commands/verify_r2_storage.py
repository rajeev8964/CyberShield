import uuid
from urllib.parse import urlparse

from django.conf import settings
from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Verify private Cloudflare R2 upload, read, and delete access."

    def handle(self, *args, **options):
        endpoint = urlparse(settings.AWS_S3_ENDPOINT_URL)
        if (
            not settings.AWS_S3_STORAGE_CONFIGURED
            or endpoint.scheme != "https"
            or not endpoint.hostname
            or not endpoint.hostname.endswith(".r2.cloudflarestorage.com")
            or settings.AWS_S3_REGION_NAME.casefold() != "auto"
        ):
            raise CommandError(
                "Cloudflare R2 is not fully configured. Set the bucket, scoped credentials, "
                "HTTPS R2 endpoint, and region auto in the service environment."
            )

        from storages.backends.s3 import S3Storage

        storage = S3Storage()
        if getattr(storage, "default_acl", None) is not None or not getattr(
            storage, "querystring_auth", True
        ):
            raise CommandError(
                "R2 storage must use private objects and authenticated access."
            )

        object_name = f"_cybershield-storage-check/{uuid.uuid4().hex}.txt"
        payload = uuid.uuid4().bytes
        saved_name = None
        stage = "upload"
        try:
            saved_name = storage.save(object_name, ContentFile(payload))
            stage = "read"
            with storage.open(saved_name, "rb") as stored_object:
                if stored_object.read() != payload:
                    raise ValueError("Storage returned different object contents.")
            stage = "delete"
            storage.delete(saved_name)
            if storage.exists(saved_name):
                raise ValueError("Storage still reports the deleted object.")
            saved_name = None
        except Exception:
            if saved_name:
                try:
                    storage.delete(saved_name)
                except Exception:
                    raise CommandError(
                        f"R2 probe failed during {stage}; cleanup also failed. "
                        "Inspect the bucket manually; credentials were not displayed."
                    ) from None
            raise CommandError(
                f"R2 probe failed during {stage}. Check bucket permissions and endpoint; "
                "credential values were not displayed."
            ) from None

        self.stdout.write(
            self.style.SUCCESS("R2 probe passed: private object uploaded, read, and deleted.")
        )
