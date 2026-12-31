"""Security-focused API tests: input validation, secret handling, error
messages, the live-discovery switch, CORS settings and the connection store."""

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from auth_support import authed_client

from app.core.errors import INTERNAL_ERROR_DETAIL, format_validation_errors
from app.core.settings import (
    DEFAULT_CORS_ORIGINS,
    ambient_live_discovery_enabled,
    get_cors_origins,
)
from app.services import cloud_connections
from app.services.aws_assume_role_service import _aws_error_message
from app.services.cloud_discovery.aws_s3_review_service import _aws_s3_error_message

SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
CONNECTION_ID = "123e4567-e89b-42d3-a456-426614174000"
ROLE_ARN = "arn:aws:iam::123456789012:role/BorderCheckerRole-border-checker-demo"


class SecretHandlingTests(unittest.TestCase):
    def test_validation_error_does_not_echo_secret_access_key(self):
        """FastAPI's default 422 body repeats the request body, which for this
        endpoint contains the secret key."""
        client = authed_client()
        for path in (
            "/api/v1/cloud-discovery/aws/s3/check-with-keys",
            "/api/v1/cloud-discovery/aws/s3/apply-with-keys",
        ):
            with self.subTest(path=path):
                response = client.post(
                    path,
                    json={
                        "access_key_id": ACCESS_KEY_ID,
                        "secret_access_key": SECRET,
                        "session_token": "SESSION-" + SECRET,
                        # bucket_name is missing on purpose
                    },
                )
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(SECRET, response.text)
                self.assertNotIn(ACCESS_KEY_ID, response.text)
                self.assertIsInstance(response.json()["detail"], str)
                self.assertIn("bucket_name", response.json()["detail"])

    def test_validation_error_formatter_ignores_input_values(self):
        message = format_validation_errors(
            [
                {
                    "type": "missing",
                    "loc": ("body", "bucket_name"),
                    "msg": "Field required",
                    "input": {"secret_access_key": SECRET},
                }
            ]
        )
        self.assertNotIn(SECRET, message)
        self.assertIn("bucket_name", message)

    def test_unexpected_sdk_error_is_not_returned_to_client(self):
        internal_text = "arn:aws:sts::999999999999:assumed-role/backend/secret-internal-detail"
        with patch(
            "app.api.cloud_discovery.check_s3_bucket_with_access_keys",
            side_effect=KeyError(internal_text),
        ), self.assertLogs("border_checker", level="WARNING"):
            response = authed_client().post(
                "/api/v1/cloud-discovery/aws/s3/check-with-keys",
                json={
                    "access_key_id": ACCESS_KEY_ID,
                    "secret_access_key": SECRET,
                    "bucket_name": "demo-bucket",
                },
            )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("999999999999", response.text)
        self.assertNotIn(SECRET, response.text)

    def test_aws_error_helpers_return_only_the_error_code(self):
        error = Exception(
            "An error occurred (ValidationError) when calling the AssumeRole operation: "
            "arn:aws:iam::999999999999:role/internal"
        )
        error.response = {"Error": {"Code": "ValidationError"}}  # type: ignore[attr-defined]
        with self.assertLogs("border_checker", level="WARNING"):
            sts_message = _aws_error_message(error)
            s3_message = _aws_s3_error_message(error, "S3 버킷 위치 조회")
        for message in (sts_message, s3_message):
            self.assertIn("ValidationError", message)
            self.assertNotIn("999999999999", message)


class InternalErrorTests(unittest.TestCase):
    def test_internal_error_returns_generic_message(self):
        internal_text = "C:\\secret\\server\\path\\pack.json exploded"
        with patch(
            "app.api.evaluate.evaluate_rules", side_effect=RuntimeError(internal_text)
        ), self.assertLogs("border_checker", level="ERROR"):
            response = authed_client().post(
                "/api/v1/evaluate-sample", json={"pack_id": "gdpr"}
            )
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json()["detail"], INTERNAL_ERROR_DETAIL)
        self.assertNotIn("secret", response.text)

    def test_wrong_input_type_returns_400_with_field_name(self):
        response = authed_client().post(
            "/api/v1/evaluate",
            json={
                "pack_id": "gdpr",
                "aws_data": {"current_region": "eu-central-1", "encryption_at_rest": "yes"},
                "policy_data": {},
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("encryption_at_rest", response.json()["detail"])


class InputValidationTests(unittest.TestCase):
    def setUp(self):
        self.client = authed_client()

    def test_invalid_bucket_names_are_rejected(self):
        for bucket_name in (
            "ab",
            "UPPERCASE-bucket",
            "bucket/../other",
            "bucket name",
            "arn:aws:s3:::*",
            "*",
            "a" * 64,
            "-starts-with-hyphen",
        ):
            with self.subTest(bucket_name=bucket_name):
                response = self.client.post(
                    "/api/v1/cloud-discovery/aws/s3/check",
                    json={"connection_id": CONNECTION_ID, "bucket_name": bucket_name},
                )
                self.assertEqual(response.status_code, 422)

    def test_wildcard_bucket_cannot_widen_the_cloudformation_role(self):
        response = self.client.post(
            "/api/v1/cloud-connections/aws/start",
            json={"connection_name": "demo", "region": "ap-northeast-2", "bucket_name": "*"},
        )
        self.assertEqual(response.status_code, 422)

    def test_invalid_role_arns_are_rejected(self):
        for role_arn in (
            "not-an-arn",
            "arn:aws:iam::123:role/short-account",
            "arn:aws:iam::123456789012:user/not-a-role",
            "arn:aws:s3:::some-bucket",
            "arn:aws:iam::123456789012:role/has space",
        ):
            with self.subTest(role_arn=role_arn):
                response = self.client.post(
                    "/api/v1/cloud-connections/aws/complete",
                    json={"connection_id": CONNECTION_ID, "role_arn": role_arn},
                )
                self.assertEqual(response.status_code, 422)

    def test_invalid_connection_id_is_rejected(self):
        response = self.client.post(
            "/api/v1/cloud-discovery/aws/s3/check",
            json={"connection_id": "../../etc/passwd", "bucket_name": "demo-bucket"},
        )
        self.assertEqual(response.status_code, 422)

    def test_invalid_tag_value_is_rejected(self):
        response = self.client.post(
            "/api/v1/cloud-discovery/aws/s3/apply-recommended-settings",
            json={
                "connection_id": CONNECTION_ID,
                "bucket_name": "demo-bucket",
                "data_type": "<script>alert(1)</script>",
            },
        )
        self.assertEqual(response.status_code, 422)

    def test_blank_optional_values_are_treated_as_missing(self):
        with patch(
            "app.api.cloud_discovery.get_connection",
            return_value={"status": "connected", "role_arn": ROLE_ARN, "external_id": "ext"},
        ), patch(
            "app.api.cloud_discovery.check_s3_bucket",
            return_value={
                "resource_id": "demo-bucket",
                "normalized_cloud_data": {"current_region": "ap-northeast-2"},
            },
        ) as mocked:
            response = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": CONNECTION_ID, "bucket_name": " demo-bucket ", "region": ""},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(mocked.call_args.kwargs["bucket_name"], "demo-bucket")
        self.assertIsNone(mocked.call_args.kwargs["region"])

    def test_check_requires_a_completed_connection(self):
        with patch(
            "app.api.cloud_discovery.get_connection",
            return_value={"status": "pending", "role_arn": None, "external_id": "ext"},
        ), patch("app.api.cloud_discovery.check_s3_bucket") as mocked:
            response = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": CONNECTION_ID, "bucket_name": "demo-bucket"},
            )
        self.assertEqual(response.status_code, 400)
        mocked.assert_not_called()


class AmbientLiveDiscoveryTests(unittest.TestCase):
    """Live mode uses the backend's own cloud credentials and the API has no
    login, so it must be switched on explicitly."""

    def test_live_mode_is_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY", None)
            self.assertFalse(ambient_live_discovery_enabled())
            client = authed_client()
            with patch("app.api.cloud_discovery.collect_aws_s3_bucket_live") as aws_live, patch(
                "app.api.cloud_discovery.collect_azure_storage_account_live"
            ) as azure_live:
                aws_response = client.post(
                    "/api/v1/cloud-discovery/aws",
                    json={"resource_id": "someone-elses-bucket", "mode": "live"},
                )
                azure_response = client.post(
                    "/api/v1/cloud-discovery/azure",
                    json={"resource_id": "someaccount", "mode": "live"},
                )
            self.assertEqual(aws_response.status_code, 403)
            self.assertEqual(azure_response.status_code, 403)
            aws_live.assert_not_called()
            azure_live.assert_not_called()

    def test_live_mode_runs_when_enabled(self):
        raw = {"region": "ap-northeast-2", "encryption": {"default_sse_enabled": True}}
        with patch.dict(os.environ, {"BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY": "true"}):
            with patch(
                "app.api.cloud_discovery.collect_aws_s3_bucket_live", return_value=raw
            ) as aws_live:
                response = authed_client().post(
                    "/api/v1/cloud-discovery/aws",
                    json={"resource_id": "my-bucket", "mode": "live"},
                )
        self.assertEqual(response.status_code, 200)
        aws_live.assert_called_once()
        self.assertEqual(response.json()["normalized_cloud_data"]["current_region"], "ap-northeast-2")

    def test_mock_mode_still_works_without_the_switch(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY", None)
            response = authed_client().post(
                "/api/v1/cloud-discovery/aws",
                json={
                    "resource_id": "demo-bucket",
                    "mode": "mock",
                    "sample_discovery": {"region": "eu-central-1"},
                },
            )
        self.assertEqual(response.status_code, 200)


class CorsSettingsTests(unittest.TestCase):
    def test_default_origins_are_localhost_only(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORDER_CHECKER_CORS_ORIGINS", None)
            self.assertEqual(get_cors_origins(), DEFAULT_CORS_ORIGINS)

    def test_origins_can_be_configured_and_wildcard_is_ignored(self):
        with patch.dict(
            os.environ,
            {"BORDER_CHECKER_CORS_ORIGINS": "https://app.example.com/, *, https://b.example.com"},
        ):
            self.assertEqual(
                get_cors_origins(), ["https://app.example.com", "https://b.example.com"]
            )
        with patch.dict(os.environ, {"BORDER_CHECKER_CORS_ORIGINS": "*"}):
            self.assertEqual(get_cors_origins(), DEFAULT_CORS_ORIGINS)

    def test_unknown_origin_gets_no_cors_header(self):
        client = authed_client()
        allowed = client.get("/health", headers={"Origin": "http://localhost:3000"})
        blocked = client.get("/health", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(
            allowed.headers.get("access-control-allow-origin"), "http://localhost:3000"
        )
        self.assertIsNone(blocked.headers.get("access-control-allow-origin"))


class ConnectionStoreTests(unittest.TestCase):
    def test_concurrent_connection_creation_keeps_every_record(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            store_path = Path(temp_dir) / "cloud_connections.json"
            with patch.object(cloud_connections, "STORE_PATH", store_path):
                created = []
                errors = []

                def create(index: int) -> None:
                    try:
                        record = cloud_connections.create_aws_connection(
                            connection_name=f"demo-{index}", region="ap-northeast-2", owner="tester"
                        )
                        created.append(record["connection_id"])
                    except Exception as error:  # pragma: no cover
                        errors.append(error)

                threads = [threading.Thread(target=create, args=(i,)) for i in range(40)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()

                self.assertEqual(errors, [])
                self.assertEqual(len(set(created)), 40)
                for connection_id in created:
                    self.assertEqual(
                        cloud_connections.get_connection(connection_id, owner="tester")["status"], "pending"
                    )
                self.assertFalse(store_path.with_name(store_path.name + ".tmp").exists())

    def test_external_ids_are_unique_per_connection(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            store_path = Path(temp_dir) / "cloud_connections.json"
            with patch.object(cloud_connections, "STORE_PATH", store_path):
                records = [
                    cloud_connections.create_aws_connection("demo", "ap-northeast-2", owner="tester")
                    for _ in range(20)
                ]
        external_ids = {record["external_id"] for record in records}
        self.assertEqual(len(external_ids), 20)
        self.assertTrue(all(len(value) == 36 for value in external_ids))
        self.assertTrue(
            all(record["external_id"] != record["connection_id"] for record in records)
        )


if __name__ == "__main__":
    unittest.main()
