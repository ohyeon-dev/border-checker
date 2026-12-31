"""Regression tests for the code-review fixes (S3 remediation safety,
HTTPS detection, fail-open policy rules, path traversal)."""

import json
import unittest

from auth_support import authed_client

from app.services.cloud_connections import build_quick_create_url
from app.services.cloud_discovery.aws_s3_review_service import (
    _policy_requires_secure_transport,
    apply_recommended_s3_settings_with_client,
)
from app.services.cloud_discovery.normalizer import _public_access_block_all_enabled
from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import load_pack
from app.services.request_merge_service import build_merged_input_from_request


def aws_error(code: str) -> Exception:
    error = Exception(code)
    error.response = {"Error": {"Code": code}}  # type: ignore[attr-defined]
    return error


EXISTING_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowAnalyticsRole",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::111122223333:role/analytics"},
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::demo-bucket/*",
        }
    ],
}


class RecordingS3Client:
    """Fake S3 client whose read behaviour can be configured per test."""

    def __init__(
        self,
        encryption_algorithm: str | None = "aws:kms",
        policy: dict | None = None,
        policy_error: str | None = None,
        tags: dict | None = None,
        tag_error: str | None = None,
    ):
        self.encryption_algorithm = encryption_algorithm
        self.policy = policy
        self.policy_error = policy_error
        self.tags = tags if tags is not None else {"cost-center": "fin-01"}
        self.tag_error = tag_error
        self.puts: dict = {}
        self.order: list[str] = []

    # reads
    def get_bucket_location(self, Bucket):
        return {"LocationConstraint": "ap-northeast-2"}

    def get_bucket_encryption(self, Bucket):
        if self.encryption_algorithm is None:
            raise aws_error("ServerSideEncryptionConfigurationNotFoundError")
        return {
            "ServerSideEncryptionConfiguration": {
                "Rules": [
                    {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": self.encryption_algorithm}}
                ]
            }
        }

    def get_public_access_block(self, Bucket):
        return {"PublicAccessBlockConfiguration": self.puts.get("pab", {})}

    def get_bucket_policy(self, Bucket):
        if self.policy_error:
            raise aws_error(self.policy_error)
        if "policy" in self.puts:
            return {"Policy": self.puts["policy"]}
        if self.policy is None:
            raise aws_error("NoSuchBucketPolicy")
        return {"Policy": json.dumps(self.policy)}

    def get_bucket_tagging(self, Bucket):
        if self.tag_error:
            raise aws_error(self.tag_error)
        tags = self.puts.get("tags", self.tags)
        if not tags:
            raise aws_error("NoSuchTagSet")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]}

    # writes
    def put_bucket_encryption(self, Bucket, ServerSideEncryptionConfiguration):
        self.order.append("encryption")
        self.puts["encryption"] = ServerSideEncryptionConfiguration

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.order.append("pab")
        self.puts["pab"] = PublicAccessBlockConfiguration

    def put_bucket_policy(self, Bucket, Policy):
        self.order.append("policy")
        self.puts["policy"] = Policy

    def put_bucket_tagging(self, Bucket, Tagging):
        self.order.append("tags")
        self.puts["tags"] = {item["Key"]: item["Value"] for item in Tagging["TagSet"]}


def apply(client, **kwargs):
    return apply_recommended_s3_settings_with_client(
        s3_client=client,
        bucket_name="demo-bucket",
        region="ap-northeast-2",
        data_type="customer_profiles",
        contains_sensitive_data=True,
        uses_processor=False,
        **kwargs,
    )


class S3RemediationSafetyTests(unittest.TestCase):
    def test_existing_kms_encryption_is_not_downgraded(self):
        client = RecordingS3Client(encryption_algorithm="aws:kms")
        result = apply(client)
        self.assertNotIn("encryption", client.puts)
        self.assertTrue(any("aws:kms" in w for w in result["warnings"]))

    def test_missing_encryption_is_configured(self):
        client = RecordingS3Client(encryption_algorithm=None)
        apply(client)
        rule = client.puts["encryption"]["Rules"][0]
        self.assertEqual(rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"], "AES256")

    def test_existing_policy_statements_are_preserved(self):
        client = RecordingS3Client(policy=EXISTING_POLICY)
        apply(client)
        sids = [s["Sid"] for s in json.loads(client.puts["policy"])["Statement"]]
        self.assertEqual(sids, ["AllowAnalyticsRole", "BorderCheckerDenyInsecureTransport"])

    def test_policy_read_failure_aborts_instead_of_overwriting(self):
        client = RecordingS3Client(policy=EXISTING_POLICY, policy_error="SlowDown")
        with self.assertRaises(RuntimeError):
            apply(client)
        self.assertNotIn("policy", client.puts)
        self.assertNotIn("tags", client.puts)

    def test_tag_read_failure_aborts_instead_of_overwriting(self):
        client = RecordingS3Client(tag_error="AccessDenied")
        with self.assertRaises(RuntimeError):
            apply(client)
        self.assertNotIn("tags", client.puts)

    def test_existing_tags_are_merged(self):
        client = RecordingS3Client()
        apply(client)
        self.assertEqual(client.puts["tags"]["cost-center"], "fin-01")
        self.assertEqual(client.puts["tags"]["data_type"], "customer_profiles")

    def test_policy_is_written_before_public_access_block(self):
        client = RecordingS3Client(encryption_algorithm=None)
        apply(client)
        self.assertLess(client.order.index("policy"), client.order.index("pab"))

    def test_only_selected_settings_are_applied(self):
        client = RecordingS3Client(encryption_algorithm=None)
        result = apply(
            client,
            apply_encryption=False,
            apply_public_access_block=True,
            apply_secure_transport_policy=False,
            apply_tags=False,
        )
        self.assertEqual(client.order, ["pab"])
        self.assertEqual(len(result["applied_changes"]), 1)

    def test_already_enforced_https_policy_is_left_untouched(self):
        enforced = {
            "Statement": [
                {
                    "Sid": "ExistingTls",
                    "Effect": "Deny",
                    "Principal": {"AWS": "*"},
                    "Action": ["s3:*"],
                    "Resource": "*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ]
        }
        client = RecordingS3Client(policy=enforced)
        apply(client)
        self.assertNotIn("policy", client.puts)


class SecureTransportDetectionTests(unittest.TestCase):
    def _policy(self, **statement):
        base = {
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
        base.update(statement)
        return json.dumps({"Statement": [base]})

    def test_deny_all_insecure_requests_is_detected(self):
        self.assertTrue(_policy_requires_secure_transport(self._policy()))

    def test_allow_statement_is_not_https_enforcement(self):
        self.assertFalse(_policy_requires_secure_transport(self._policy(Effect="Allow")))

    def test_partial_action_is_not_https_enforcement(self):
        self.assertFalse(_policy_requires_secure_transport(self._policy(Action="s3:GetObject")))

    def test_policy_without_tls_statement_is_false_not_unknown(self):
        self.assertIs(_policy_requires_secure_transport(json.dumps(EXISTING_POLICY)), False)

    def test_missing_policy_is_reported_as_not_enforced(self):
        from app.services.cloud_discovery.aws_s3_review_service import (
            check_s3_bucket_with_client,
        )

        result = check_s3_bucket_with_client(RecordingS3Client(policy=None), "demo-bucket")
        self.assertIs(result["normalized_cloud_data"]["encryption_in_transit"], False)

    def test_partial_public_access_block_is_not_confirmed(self):
        self.assertFalse(_public_access_block_all_enabled({"BlockPublicAcls": True}))
        self.assertIsNone(_public_access_block_all_enabled({}))


def pipa_input(**policy_overrides):
    policy = {
        "dataset_name": "kr-dataset",
        "target_region": "us-east-1",
        "lawful_basis": "consent",
        "processing_purpose_defined": True,
        "data_minimized": True,
        "retention_period_defined": True,
        "privacy_policy_available": True,
        "privacy_notice_available": True,
        "consent_notice_clear": True,
        "separate_consent_for_transfer": True,
        "cross_border_notice_provided": True,
        "transfer_protection_measures_ready": True,
        "onward_transfer_controls": True,
        "data_subject_rights_process_ready": True,
        "privacy_officer_assigned": True,
        "breach_response_ready": True,
        "dpa_in_place": True,
        "processor_public_disclosure": True,
        "processor_supervision_done": True,
        "subprocessor_controls_in_place": True,
    }
    policy.update(policy_overrides)
    return build_merged_input_from_request(
        pack_id="korea_pipa",
        aws_data={
            "current_region": "ap-northeast-2",
            "encryption_at_rest": True,
            "encryption_in_transit": True,
            "access_control_in_place": True,
            "data_type": "customer_profiles",
            "contains_sensitive_data": False,
            "has_unique_identifier": False,
            "uses_resident_registration_number": False,
            "uses_processor": True,
            "is_automated_decision_only": False,
        },
        policy_data=policy,
    )


class PolicyRuleFixTests(unittest.TestCase):
    def test_pipa_complete_consent_route_allows(self):
        result = evaluate_rules(pipa_input(), load_pack("korea_pipa"))
        self.assertEqual(result["final_decision"], "allow")

    def test_pipa_unknown_dpa_is_not_allowed(self):
        result = evaluate_rules(pipa_input(dpa_in_place=None), load_pack("korea_pipa"))
        self.assertEqual(result["final_decision"], "manual_review")
        self.assertIn(
            "pipa-art-26-processor-agreement-unknown",
            [rule["rule_id"] for rule in result["triggered_rules"]],
        )

    def test_pipa_unknown_retention_is_flagged(self):
        result = evaluate_rules(pipa_input(retention_period_defined=None), load_pack("korea_pipa"))
        self.assertEqual(result["final_decision"], "condition_allow")

    def test_pipa_domestic_processing_has_allow_path(self):
        merged = pipa_input(target_region="ap-northeast-2")
        result = evaluate_rules(merged, load_pack("korea_pipa"))
        self.assertEqual(result["final_decision"], "allow")
        self.assertIn(
            "pipa-domestic-processing-path",
            [rule["rule_id"] for rule in result["triggered_rules"]],
        )
        self.assertEqual(merged["current_country"], "KR")

    def test_gdpr_non_eu_subjects_are_not_treated_as_eea_internal(self):
        context = {
            "lawful_basis": "contract",
            "data_subject_region": "KR",
            "target_region": "us-east-1",
            "target_country_known": True,
            "is_third_country_transfer": False,
        }
        result = evaluate_rules(context, load_pack("gdpr"))
        rule_ids = [rule["rule_id"] for rule in result["triggered_rules"]]
        self.assertNotIn("gdpr-eea-internal-transfer-path", rule_ids)
        self.assertIn("gdpr-art-3-territorial-scope-review", rule_ids)
        self.assertEqual(result["final_decision"], "manual_review")

    def test_gdpr_unknown_lawful_basis_is_denied(self):
        for value in (None, "", "unknown"):
            with self.subTest(value=value):
                result = evaluate_rules(
                    {"lawful_basis": value, "data_subject_region": "EU"},
                    load_pack("gdpr"),
                )
                self.assertEqual(result["final_decision"], "deny")

    def test_saudi_unknown_destination_is_not_reported_as_domestic(self):
        from app.services.derived_fields import build_derived_fields
        from app.services.explanation_service import build_transfer_sentence
        from app.services.pack_loader import load_input_schema

        derived = build_derived_fields(
            {"target_region": "unknown-region"}, load_input_schema("saudi_pdpl")
        )
        self.assertIsNone(derived["transfer_outside_kingdom"])
        wording = load_pack("saudi_pdpl")["transfer_wording"]
        self.assertIn("판단하지 못했습니다", build_transfer_sentence(derived, wording))


class PathTraversalTests(unittest.TestCase):
    def test_sample_file_traversal_is_rejected(self):
        client = authed_client()
        for name in ("../data/cloud_connections.json", "C:/Windows/win.ini", "/etc/passwd"):
            with self.subTest(name=name):
                response = client.post("/api/v1/merge-sample", json={"aws_file_name": name})
                self.assertEqual(response.status_code, 400)

    def test_pack_file_traversal_is_rejected(self):
        response = authed_client().post(
            "/api/v1/evaluate",
            json={
                "pack_id": "gdpr",
                "aws_data": {},
                "policy_data": {},
                "schema_file_name": "../korea_pipa/input_schema_v1.json",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_missing_file_error_does_not_leak_absolute_path(self):
        response = authed_client().post(
            "/api/v1/merge-sample", json={"aws_file_name": "no_such.json"}
        )
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(":\\", response.json()["detail"])
        self.assertNotIn("/sample_inputs", response.json()["detail"])


class PackApiTests(unittest.TestCase):
    def test_rules_endpoint_works_for_every_pack(self):
        from app.services.pack_loader import list_supported_pack_ids

        client = authed_client()
        for pack_id in list_supported_pack_ids():
            with self.subTest(pack_id=pack_id):
                self.assertEqual(client.get(f"/api/v1/packs/{pack_id}/rules").status_code, 200)
                self.assertEqual(client.get(f"/api/v1/packs/{pack_id}/detail").status_code, 200)


class CloudFormationUrlTests(unittest.TestCase):
    def test_quick_create_url_passes_bucket_and_remediation(self):
        url = build_quick_create_url(
            connection_name="demo",
            region="ap-northeast-2",
            external_id="ext",
            bucket_name="demo-bucket",
            enable_remediation=True,
        )
        self.assertIn("param_DemoBucketArn=arn%3Aaws%3As3%3A%3A%3Ademo-bucket", url)
        self.assertIn("param_EnableRemediation=true", url)


if __name__ == "__main__":
    unittest.main()
