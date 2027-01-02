from django.test import SimpleTestCase

from cybershield_site.settings import _s3_storage_is_configured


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
