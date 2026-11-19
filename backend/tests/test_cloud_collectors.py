"""Tests for the code that talks to AWS / Azure SDKs.

The SDKs are replaced by small fakes injected into ``sys.modules``, so these
tests run without boto3, Azure packages, credentials or network. They check
our own logic around the SDK calls (parameters passed, error mapping, value
interpretation). They do not prove behaviour against the real cloud.
"""

import sys
import types
import unittest
from unittest.mock import patch

from app.services import aws_assume_role_service
from app.services.cloud_discovery.aws_collector import collect_aws_s3_bucket_live
from app.services.cloud_discovery.azure_collector import collect_azure_storage_account_live
from app.services.cloud_discovery.normalizer import normalize_cloud_discovery


class FakeClientError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeSts:
    def __init__(self, recorder, fail_with=None):
        self.recorder = recorder
        self.fail_with = fail_with

    def assume_role(self, **kwargs):
        self.recorder["assume_role"] = kwargs
        if self.fail_with:
            raise self.fail_with
        return {
            "Credentials": {
                "AccessKeyId": "ASIATEMPORARYKEY0001",
                "SecretAccessKey": "temp-secret",
                "SessionToken": "temp-token",
            }
        }

    def get_caller_identity(self):
        return {"Account": "123456789012", "Arn": "arn:aws:sts::123456789012:assumed-role/x/y"}


def fake_boto3(recorder, client_factory):
    module = types.ModuleType("boto3")

    def client(service_name, **kwargs):
        recorder.setdefault("clients", []).append((service_name, kwargs))
        return client_factory(service_name, kwargs)

    module.client = client
    return module


def fake_botocore():
    botocore = types.ModuleType("botocore")
    exceptions = types.ModuleType("botocore.exceptions")
    exceptions.ClientError = FakeClientError
    botocore.exceptions = exceptions
    return {"botocore": botocore, "botocore.exceptions": exceptions}


class AssumeRoleTests(unittest.TestCase):
    def test_assume_role_sends_external_id_and_uses_temporary_credentials(self):
        recorder = {}
        boto3 = fake_boto3(recorder, lambda name, kwargs: FakeSts(recorder))
        with patch.dict(sys.modules, {"boto3": boto3}):
            identity = aws_assume_role_service.test_assume_role(
                role_arn="arn:aws:iam::123456789012:role/demo", external_id="ext-123"
            )
            aws_assume_role_service.build_boto3_client(
                "s3", "arn:aws:iam::123456789012:role/demo", "ext-123", "ap-northeast-2"
            )

        self.assertEqual(identity["Account"], "123456789012")
        self.assertEqual(recorder["assume_role"]["ExternalId"], "ext-123")
        self.assertEqual(recorder["assume_role"]["RoleArn"], "arn:aws:iam::123456789012:role/demo")
        self.assertLessEqual(len(recorder["assume_role"]["RoleSessionName"]), 64)
        service_name, kwargs = recorder["clients"][-1]
        self.assertEqual(service_name, "s3")
        self.assertEqual(kwargs["aws_session_token"], "temp-token")
        self.assertEqual(kwargs["region_name"], "ap-northeast-2")

    def test_access_denied_is_mapped_to_a_safe_message(self):
        recorder = {}
        error = FakeClientError("AccessDenied")
        error.args = ("An error occurred (AccessDenied): arn:aws:iam::999999999999:role/backend",)
        boto3 = fake_boto3(recorder, lambda name, kwargs: FakeSts(recorder, fail_with=error))
        with patch.dict(sys.modules, {"boto3": boto3}):
            with self.assertRaises(RuntimeError) as caught:
                aws_assume_role_service.assume_role("arn:aws:iam::123456789012:role/demo", "ext", "s")
        self.assertIn("ExternalId", str(caught.exception))
        self.assertNotIn("999999999999", str(caught.exception))

    def test_missing_boto3_gives_a_clear_error(self):
        with patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaises(RuntimeError) as caught:
                aws_assume_role_service.assume_role("arn:aws:iam::123456789012:role/demo", "ext", "s")
        self.assertIn("boto3", str(caught.exception))


class FakeS3:
    def __init__(self, location=None, encryption=None, policy=None, block=None, tags=None):
        self.location = location
        self.encryption = encryption
        self.policy = policy
        self.block = block
        self.tags = tags

    @staticmethod
    def _result(value):
        if isinstance(value, Exception):
            raise value
        return value

    def get_bucket_location(self, Bucket):
        return self._result(self.location)

    def get_bucket_encryption(self, Bucket):
        return self._result(self.encryption)

    def get_bucket_policy(self, Bucket):
        return self._result(self.policy)

    def get_public_access_block(self, Bucket):
        return self._result(self.block)

    def get_bucket_tagging(self, Bucket):
        return self._result(self.tags)


class AwsLiveCollectorTests(unittest.TestCase):
    def _collect(self, s3):
        modules = {"boto3": fake_boto3({}, lambda name, kwargs: s3), **fake_botocore()}
        with patch.dict(sys.modules, modules):
            return collect_aws_s3_bucket_live("demo-bucket")

    def test_unconfigured_bucket_is_reported_conservatively(self):
        raw = self._collect(
            FakeS3(
                location={"LocationConstraint": None},
                encryption=FakeClientError("ServerSideEncryptionConfigurationNotFoundError"),
                policy=FakeClientError("NoSuchBucketPolicy"),
                block=FakeClientError("NoSuchPublicAccessBlockConfiguration"),
                tags=FakeClientError("NoSuchTagSet"),
            )
        )
        # No LocationConstraint means us-east-1.
        self.assertEqual(raw["region"], "us-east-1")
        # No bucket-level config, but S3 still applies SSE-S3 by default.
        self.assertFalse(raw["encryption"]["default_sse_enabled"])
        self.assertTrue(raw["encryption"]["effective"])
        # No policy at all means HTTPS is definitely not enforced.
        self.assertFalse(raw["bucket_policy"]["secure_transport_required"])

        normalized = normalize_cloud_discovery("aws", "s3_bucket", "demo-bucket", raw)
        data = normalized.normalized_cloud_data
        self.assertTrue(data["encryption_at_rest"])
        self.assertFalse(data["encryption_in_transit"])
        self.assertIsNone(data["access_control_in_place"])
        self.assertIsNone(data["contains_sensitive_data"])

    def test_access_denied_stays_unknown_instead_of_false(self):
        raw = self._collect(
            FakeS3(
                location={"LocationConstraint": "EU"},
                encryption=FakeClientError("AccessDenied"),
                policy=FakeClientError("AccessDenied"),
                block=FakeClientError("AccessDenied"),
                tags=FakeClientError("AccessDenied"),
            )
        )
        self.assertEqual(raw["region"], "eu-west-1")  # legacy "EU" constraint
        self.assertIsNone(raw["encryption"]["default_sse_enabled"])
        self.assertIsNone(raw["bucket_policy"]["secure_transport_required"])

    def test_unreadable_bucket_location_is_a_client_error(self):
        with self.assertRaises(ValueError):
            self._collect(FakeS3(location=FakeClientError("NoSuchBucket")))

    def test_missing_boto3_gives_a_clear_error(self):
        with patch.dict(sys.modules, {"boto3": None}):
            with self.assertRaises(RuntimeError):
                collect_aws_s3_bucket_live("demo-bucket")


def fake_azure_modules(account):
    azure = types.ModuleType("azure")
    identity = types.ModuleType("azure.identity")
    mgmt = types.ModuleType("azure.mgmt")
    storage = types.ModuleType("azure.mgmt.storage")

    class DefaultAzureCredential:
        pass

    class StorageManagementClient:
        def __init__(self, credential, subscription_id):
            self.subscription_id = subscription_id
            self.storage_accounts = types.SimpleNamespace(
                get_properties=lambda resource_group, name: account
            )

    identity.DefaultAzureCredential = DefaultAzureCredential
    storage.StorageManagementClient = StorageManagementClient
    return {
        "azure": azure,
        "azure.identity": identity,
        "azure.mgmt": mgmt,
        "azure.mgmt.storage": storage,
    }


class AzureLiveCollectorTests(unittest.TestCase):
    def test_storage_account_properties_are_normalized(self):
        account = types.SimpleNamespace(
            location="koreacentral",
            encryption=types.SimpleNamespace(
                services=types.SimpleNamespace(blob=types.SimpleNamespace(enabled=True))
            ),
            enable_https_traffic_only=True,
            minimum_tls_version="TLS1_2",
            public_network_access="Disabled",
            allow_blob_public_access=False,
            network_rule_set=types.SimpleNamespace(default_action="Deny"),
            tags={"data_type": "customer_profiles", "contains_sensitive_data": "false"},
        )
        with patch.dict(sys.modules, fake_azure_modules(account)):
            raw = collect_azure_storage_account_live("demoaccount", "sub-id", "rg-demo")

        self.assertEqual(raw["location"], "koreacentral")
        self.assertTrue(raw["supports_https_traffic_only"])

        data = normalize_cloud_discovery(
            "azure", "storage_account", "demoaccount", raw
        ).normalized_cloud_data
        self.assertEqual(data["current_region"], "koreacentral")
        self.assertTrue(data["encryption_at_rest"])
        self.assertTrue(data["encryption_in_transit"])
        self.assertTrue(data["access_control_in_place"])
        self.assertFalse(data["contains_sensitive_data"])
        self.assertEqual(data["data_type"], "customer_profiles")

    def test_subscription_and_resource_group_are_required(self):
        account = types.SimpleNamespace()
        with patch.dict(sys.modules, fake_azure_modules(account)), patch.dict(
            "os.environ", {}, clear=False
        ):
            import os

            os.environ.pop("AZURE_SUBSCRIPTION_ID", None)
            os.environ.pop("AZURE_RESOURCE_GROUP", None)
            with self.assertRaises(RuntimeError):
                collect_azure_storage_account_live("demoaccount", None, None)


if __name__ == "__main__":
    unittest.main()
