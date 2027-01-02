import tempfile
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from django.core.files.storage import FileSystemStorage
from django.core.management import call_command, CommandError
from django.test import SimpleTestCase
from django.test import override_settings

from cybershield_site.settings import (
    _is_persistent_file_root,
    _s3_storage_is_configured,
)


class S3StorageConfigurationTests(SimpleTestCase):
    base_environment = {
        "AWS_STORAGE_BUCKET_NAME": "private-documents",
        "AWS_ACCESS_KEY_ID": "test-access-key",
        "AWS_SECRET_ACCESS_KEY": "test-secret-key",
    }

    def test_requires_bucket_and_credentials(self):
        self.assertFalse(_s3_storage_is_configured({}))
        self.assertTrue(_s3_storage_is_configured(self.base_environment))

    def test_custom_endpoint_requires_https_and_region(self):
        missing_region = {
            **self.base_environment,
            "AWS_S3_ENDPOINT_URL": "https://account.r2.cloudflarestorage.com",
        }
        self.assertFalse(_s3_storage_is_configured(missing_region))

        r2_environment = {
            **missing_region,
            "AWS_S3_REGION_NAME": "auto",
        }
        self.assertTrue(_s3_storage_is_configured(r2_environment))

        insecure_endpoint = {
            **r2_environment,
            "AWS_S3_ENDPOINT_URL": "http://account.r2.cloudflarestorage.com",
        }
        self.assertFalse(_s3_storage_is_configured(insecure_endpoint))

    def test_temporary_paths_are_not_accepted_as_persistent_storage(self):
        temporary_path = Path(tempfile.gettempdir()) / "cybershield"
        durable_path = Path(Path.cwd().anchor) / "var" / "data" / "cybershield"

        self.assertFalse(_is_persistent_file_root(str(temporary_path)))
        self.assertTrue(_is_persistent_file_root(str(durable_path)))


class R2StorageProbeTests(SimpleTestCase):
    @override_settings(
        AWS_S3_STORAGE_CONFIGURED=True,
        AWS_S3_ENDPOINT_URL="https://example-account.r2.cloudflarestorage.com",
        AWS_S3_REGION_NAME="auto",
    )
    def test_probe_uploads_reads_and_deletes_a_unique_private_object(self):
        with tempfile.TemporaryDirectory() as directory:
            storage = FileSystemStorage(location=directory, base_url=None)
            storage.default_acl = None
            storage.querystring_auth = True
            output = StringIO()
            with patch("storages.backends.s3.S3Storage", return_value=storage):
                call_command("verify_r2_storage", stdout=output)

            self.assertIn("uploaded, read, and deleted", output.getvalue())
            self.assertFalse(any(path.is_file() for path in Path(directory).rglob("*")))

    @override_settings(
        AWS_S3_STORAGE_CONFIGURED=False,
        AWS_S3_ENDPOINT_URL="",
        AWS_S3_REGION_NAME="",
    )
    def test_probe_refuses_to_run_without_configured_storage(self):
        with self.assertRaises(CommandError):
            call_command("verify_r2_storage", stdout=StringIO())
