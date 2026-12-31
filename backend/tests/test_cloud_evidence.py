"""Server-side cloud evidence: facts the backend read itself cannot be
replaced by values in the evaluation request."""

import copy
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from auth_support import TEST_USER, authed_client

from app.services import cloud_evidence
from app.services.cloud_evidence import (
    MAX_RECORDS,
    apply_evidence,
    clear_evidence,
    get_evidence,
    store_evidence,
)

from test_pack_scenarios import load_scenarios

ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# What the server "read" from the bucket: encrypted at rest, but HTTPS is not
# enforced and public access is not fully blocked.
WEAK_BUCKET = {
    "current_region": "ap-northeast-2",
    "encryption_at_rest": True,
    "encryption_in_transit": False,
    "access_control_in_place": False,
    "data_type": None,
    "contains_sensitive_data": None,
    "uses_processor": None,
}


def scenario(scenario_id):
    return copy.deepcopy(next(s for s in load_scenarios() if s["scenario_id"] == scenario_id))


class CloudEvidenceApiTests(unittest.TestCase):
    def setUp(self):
        clear_evidence()
        self.client = authed_client()

    def _check_bucket(self, normalized=None):
        """Run the access-key bucket check with AWS replaced by a fake result."""
        with patch(
            "app.api.cloud_discovery.check_s3_bucket_with_access_keys",
            return_value={
                "resource_id": "demo-bucket",
                "normalized_cloud_data": dict(normalized or WEAK_BUCKET),
            },
        ):
            response = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check-with-keys",
                json={
                    "access_key_id": ACCESS_KEY_ID,
                    "secret_access_key": "secret",
                    "bucket_name": "demo-bucket",
                },
            )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def _evaluate(self, base, evidence_id=None, **extra):
        body = {
            "pack_id": base["pack_id"],
            "aws_data": base["aws_data"],
            "policy_data": base["policy_data"],
            **extra,
        }
        if evidence_id:
            body["cloud_evidence_id"] = evidence_id
        return self.client.post("/api/v1/evaluate", json=body)

    def test_bucket_check_returns_an_evidence_id(self):
        body = self._check_bucket()
        self.assertRegex(body["cloud_evidence_id"], r"^[0-9a-f-]{36}$")
        self.assertTrue(body["cloud_evidence_expires_at"])
        stored = get_evidence(body["cloud_evidence_id"], owner=TEST_USER)
        self.assertEqual(stored["resource_id"], "demo-bucket")
        # Unknown (None) facts are not stored, so they are not locked either.
        self.assertNotIn("contains_sensitive_data", stored["facts"])

    def test_tampered_request_values_are_replaced_by_server_facts(self):
        """The scenario claims every security control is on. The server knows
        the bucket does not enforce HTTPS, so the result must not be allow."""
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        base = scenario("kr-local-processing-secure")
        self.assertTrue(base["aws_data"]["encryption_in_transit"])

        without_evidence = self._evaluate(base).json()
        with_evidence = self._evaluate(base, evidence_id).json()

        self.assertEqual(without_evidence["final_decision"], "allow")
        self.assertIsNone(without_evidence["cloud_evidence"])

        self.assertEqual(with_evidence["final_decision"], "condition_allow")
        self.assertFalse(with_evidence["merged_input"]["encryption_in_transit"])
        self.assertFalse(with_evidence["merged_input"]["baseline_security_controls_ready"])
        evidence = with_evidence["cloud_evidence"]
        self.assertEqual(evidence["evidence_id"], evidence_id)
        self.assertIn("encryption_in_transit", evidence["overridden_fields"])
        self.assertIn("access_control_in_place", evidence["overridden_fields"])
        self.assertNotIn("encryption_at_rest", evidence["overridden_fields"])

    def test_policy_data_cannot_override_server_facts(self):
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        base = scenario("kr-local-processing-secure")
        base["policy_data"]["encryption_in_transit"] = True
        base["policy_data"]["access_control_in_place"] = True
        result = self._evaluate(base, evidence_id).json()
        self.assertFalse(result["merged_input"]["encryption_in_transit"])
        self.assertFalse(result["merged_input"]["access_control_in_place"])
        self.assertNotEqual(result["final_decision"], "allow")

    def test_facts_the_cloud_could_not_tell_stay_user_answers(self):
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        base = scenario("kr-local-processing-secure")
        result = self._evaluate(base, evidence_id).json()
        # uses_processor was unknown to the cloud check, so the user's answer is kept.
        self.assertTrue(result["merged_input"]["uses_processor"])
        self.assertNotIn("uses_processor", result["cloud_evidence"]["verified_fields"])

    def test_observation_states_where_cloud_facts_came_from(self):
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        base = scenario("kr-local-processing-secure")
        plain = self._evaluate(base).json()["evaluation_trace"]["input_observations"]
        verified = self._evaluate(base, evidence_id).json()["evaluation_trace"]["input_observations"]
        self.assertTrue(any("서버 검증 없음" in line for line in plain))
        self.assertTrue(any("서버가 직접 조회" in line for line in verified))

    def test_pack_specific_field_names_are_locked_too(self):
        evidence_id = self._check_bucket(
            {**WEAK_BUCKET, "current_region": "tw-taipei-dc", "contains_sensitive_data": True, "uses_processor": True}
        )["cloud_evidence_id"]
        base = scenario("tw-in-country-processing")
        self.assertFalse(base["aws_data"]["contains_article6_sensitive_data"])
        result = self._evaluate(base, evidence_id).json()
        self.assertTrue(result["merged_input"]["contains_article6_sensitive_data"])
        self.assertTrue(result["merged_input"]["uses_commissioned_processor"])
        self.assertNotEqual(result["final_decision"], "allow")

    def test_merge_preview_uses_the_same_evidence(self):
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        base = scenario("kr-local-processing-secure")
        response = self.client.post(
            "/api/v1/merge",
            json={
                "pack_id": base["pack_id"],
                "aws_data": base["aws_data"],
                "policy_data": base["policy_data"],
                "cloud_evidence_id": evidence_id,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["merged_input"]["encryption_in_transit"])

    def test_unknown_evidence_id_is_rejected_not_ignored(self):
        """Silently ignoring a bad id would fall back to unverified values."""
        base = scenario("kr-local-processing-secure")
        response = self._evaluate(base, "123e4567-e89b-42d3-a456-426614174000")
        self.assertEqual(response.status_code, 400)
        self.assertIn("다시", response.json()["detail"])

    def test_malformed_evidence_id_is_a_validation_error(self):
        base = scenario("kr-local-processing-secure")
        response = self._evaluate(base, "../../etc/passwd")
        self.assertEqual(response.status_code, 422)

    def test_expired_evidence_is_rejected(self):
        evidence_id = self._check_bucket()["cloud_evidence_id"]
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        with patch.object(cloud_evidence, "_now", return_value=later):
            response = self._evaluate(scenario("kr-local-processing-secure"), evidence_id)
        self.assertEqual(response.status_code, 400)

    def test_role_based_check_also_returns_an_evidence_id(self):
        with patch(
            "app.api.cloud_discovery.get_connection",
            return_value={
                "status": "connected",
                "role_arn": "arn:aws:iam::123456789012:role/demo",
                "external_id": "ext",
            },
        ), patch(
            "app.api.cloud_discovery.check_s3_bucket",
            return_value={"resource_id": "demo-bucket", "normalized_cloud_data": dict(WEAK_BUCKET)},
        ):
            response = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={
                    "connection_id": "123e4567-e89b-42d3-a456-426614174000",
                    "bucket_name": "demo-bucket",
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            get_evidence(response.json()["cloud_evidence_id"], owner=TEST_USER)["source"], "aws_s3_check_iam_role"
        )


class CloudEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        clear_evidence()

    def test_ids_are_random_and_distinct(self):
        ids = {store_evidence("aws", "bucket", {"encryption_at_rest": True}, "test", owner=TEST_USER)["evidence_id"] for _ in range(50)}
        self.assertEqual(len(ids), 50)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f-]{36}", value) for value in ids))

    def test_store_size_is_bounded(self):
        first = store_evidence("aws", "bucket-0", {"encryption_at_rest": True}, "test", owner=TEST_USER)
        for index in range(MAX_RECORDS):
            store_evidence("aws", f"bucket-{index + 1}", {"encryption_at_rest": True}, "test", owner=TEST_USER)
        self.assertEqual(len(cloud_evidence._RECORDS), MAX_RECORDS)
        with self.assertRaises(ValueError):
            get_evidence(first["evidence_id"], owner=TEST_USER)

    def test_apply_evidence_does_not_modify_the_request_objects(self):
        record = store_evidence("aws", "bucket", {"encryption_at_rest": False}, "test", owner=TEST_USER)
        aws_data = {"encryption_at_rest": True}
        policy_data = {"encryption_at_rest": True, "lawful_basis": "contract"}
        new_aws, new_policy, summary = apply_evidence("gdpr", aws_data, policy_data, record)
        self.assertEqual(aws_data, {"encryption_at_rest": True})
        self.assertIn("encryption_at_rest", policy_data)
        self.assertFalse(new_aws["encryption_at_rest"])
        self.assertNotIn("encryption_at_rest", new_policy)
        self.assertEqual(new_policy["lawful_basis"], "contract")
        self.assertEqual(summary["overridden_fields"], ["encryption_at_rest"])


if __name__ == "__main__":
    unittest.main()
