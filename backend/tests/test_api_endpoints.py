"""End-to-end tests through the HTTP API (FastAPI TestClient, no network)."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from auth_support import TEST_USER, authed_client

from app.services import cloud_connections
from app.services.pack_loader import list_supported_pack_ids, load_pack

from test_pack_scenarios import load_scenarios

ROLE_ARN = "arn:aws:iam::123456789012:role/BorderCheckerRole-border-checker-demo"


class PackApiTests(unittest.TestCase):
    def setUp(self):
        self.client = authed_client()

    def test_root_and_health(self):
        self.assertEqual(self.client.get("/").json()["status"], "ok")
        self.assertEqual(self.client.get("/health").json(), {"status": "healthy"})

    def test_pack_list_matches_registry_and_rule_counts(self):
        response = self.client.get("/api/v1/packs")
        self.assertEqual(response.status_code, 200)
        summaries = {item["pack_id"]: item for item in response.json()}
        self.assertEqual(set(summaries), set(list_supported_pack_ids()))
        for pack_id, summary in summaries.items():
            with self.subTest(pack_id=pack_id):
                self.assertEqual(summary["rule_count"], len(load_pack(pack_id)["rules"]))
                self.assertEqual(
                    self.client.get(f"/api/v1/packs/{pack_id}").json()["rule_count"],
                    summary["rule_count"],
                )

    def test_unknown_pack_returns_404(self):
        for path in ("/api/v1/packs/nope", "/api/v1/packs/nope/detail", "/api/v1/packs/nope/rules"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)

    def test_single_rule_lookup(self):
        rule_id = load_pack("gdpr")["rules"][0]["rule_id"]
        found = self.client.get(f"/api/v1/packs/gdpr/rules/{rule_id}")
        missing = self.client.get("/api/v1/packs/gdpr/rules/no-such-rule")
        self.assertEqual(found.status_code, 200)
        self.assertEqual(found.json()["rule_id"], rule_id)
        self.assertEqual(missing.status_code, 404)


class EvaluateApiTests(unittest.TestCase):
    def setUp(self):
        self.client = authed_client()

    def test_demo_scenarios_evaluate_to_expected_decisions_over_http(self):
        scenarios = self.client.get("/api/v1/samples/demo").json()["scenarios"]
        self.assertEqual(len(scenarios), 4)
        for scenario in scenarios:
            with self.subTest(scenario=scenario["scenario_id"]):
                response = self.client.post(
                    "/api/v1/evaluate",
                    json={
                        "pack_id": "gdpr",
                        "aws_data": scenario["aws_data"],
                        "policy_data": scenario["policy_data"],
                    },
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["final_decision"], scenario["expected_decision"])

    def test_every_pack_scenario_evaluates_over_http(self):
        for scenario in load_scenarios():
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                response = self.client.post(
                    "/api/v1/evaluate",
                    json={
                        "pack_id": scenario["pack_id"],
                        "aws_data": scenario["aws_data"],
                        "policy_data": scenario["policy_data"],
                    },
                )
                self.assertEqual(response.status_code, 200)
                body = response.json()
                self.assertEqual(body["final_decision"], scenario["expected_decision"])
                self.assertEqual(body["pack_info"]["pack_id"], scenario["pack_id"])
                self.assertEqual(
                    body["evaluation_trace"]["evaluated_rule_count"],
                    len(load_pack(scenario["pack_id"])["rules"]),
                )

    def test_merge_returns_derived_fields(self):
        scenario = next(s for s in load_scenarios() if s["scenario_id"] == "us-scc-conditional")
        response = self.client.post(
            "/api/v1/merge",
            json={
                "pack_id": "gdpr",
                "aws_data": scenario["aws_data"],
                "policy_data": scenario["policy_data"],
            },
        )
        self.assertEqual(response.status_code, 200)
        merged = response.json()["merged_input"]
        self.assertEqual(merged["target_country"], "US")
        self.assertTrue(merged["is_third_country_transfer"])
        self.assertFalse(merged["adequacy_decision_exists"])
        self.assertTrue(merged["transfer_safeguards_available"])
        self.assertEqual(merged["current_country"], "DE")

    def test_missing_required_fields_are_named_in_a_400(self):
        response = self.client.post(
            "/api/v1/evaluate",
            json={"pack_id": "gdpr", "aws_data": {}, "policy_data": {}},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("current_region", response.json()["detail"])

    def test_unknown_pack_id_returns_404(self):
        for path in ("/api/v1/evaluate", "/api/v1/merge"):
            with self.subTest(path=path):
                response = self.client.post(
                    path, json={"pack_id": "nope", "aws_data": {}, "policy_data": {}}
                )
                self.assertEqual(response.status_code, 404)

    def test_bundled_sample_endpoints_work(self):
        merged = self.client.post("/api/v1/merge-sample", json={})
        evaluated = self.client.post("/api/v1/evaluate-sample", json={})
        self.assertEqual(merged.status_code, 200)
        self.assertEqual(evaluated.status_code, 200)
        self.assertIn(
            evaluated.json()["final_decision"],
            {"deny", "manual_review", "condition_allow", "allow"},
        )


class AwsConnectionFlowTests(unittest.TestCase):
    """IAM Role + ExternalId onboarding, with AWS itself replaced by fakes."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        store_path = Path(self.temp_dir.name) / "cloud_connections.json"
        self.store_patch = patch.object(cloud_connections, "STORE_PATH", store_path)
        self.store_patch.start()
        self.client = authed_client()

    def tearDown(self):
        self.store_patch.stop()
        self.temp_dir.cleanup()

    def _start(self):
        response = self.client.post(
            "/api/v1/cloud-connections/aws/start",
            json={
                "connection_name": "demo",
                "region": "ap-northeast-2",
                "bucket_name": "demo-bucket",
                "enable_remediation": False,
            },
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_full_flow_uses_the_server_side_external_id(self):
        started = self._start()
        self.assertIn("param_EnableRemediation=false", started["cloudformation_url"])
        self.assertIn("demo-bucket", started["cloudformation_url"])

        # Checking a bucket before the role is verified must be refused.
        early = self.client.post(
            "/api/v1/cloud-discovery/aws/s3/check",
            json={"connection_id": started["connection_id"], "bucket_name": "demo-bucket"},
        )
        self.assertEqual(early.status_code, 400)

        with patch(
            "app.api.cloud_connections.test_assume_role",
            return_value={"Account": "123456789012", "Arn": ROLE_ARN},
        ) as assume:
            completed = self.client.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": started["connection_id"], "role_arn": ROLE_ARN},
            )
        self.assertEqual(completed.status_code, 200)
        self.assertEqual(completed.json()["status"], "connected")
        # The ExternalId passed to STS is the one the server generated and
        # stored; the client never supplies it in this request.
        self.assertEqual(assume.call_args.kwargs["external_id"], started["external_id"])

        with patch(
            "app.api.cloud_discovery.check_s3_bucket",
            return_value={
                "resource_id": "demo-bucket",
                "normalized_cloud_data": {"current_region": "ap-northeast-2"},
            },
        ) as check:
            checked = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": started["connection_id"], "bucket_name": "demo-bucket"},
            )
        self.assertEqual(checked.status_code, 200)
        self.assertEqual(check.call_args.kwargs["role_arn"], ROLE_ARN)
        self.assertEqual(check.call_args.kwargs["external_id"], started["external_id"])

    def test_failed_role_check_marks_connection_failed(self):
        started = self._start()
        with patch(
            "app.api.cloud_connections.test_assume_role",
            side_effect=RuntimeError("AWS 역할 위임에 실패했습니다."),
        ):
            response = self.client.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": started["connection_id"], "role_arn": ROLE_ARN},
            )
        self.assertEqual(response.status_code, 400)
        record = cloud_connections.get_connection(started["connection_id"], owner=TEST_USER)
        self.assertEqual(record["status"], "failed")

    def test_unknown_connection_returns_404(self):
        response = self.client.post(
            "/api/v1/cloud-connections/aws/complete",
            json={
                "connection_id": "123e4567-e89b-42d3-a456-426614174000",
                "role_arn": ROLE_ARN,
            },
        )
        self.assertEqual(response.status_code, 404)

    def test_each_connection_gets_its_own_external_id(self):
        first, second = self._start(), self._start()
        self.assertNotEqual(first["external_id"], second["external_id"])
        self.assertNotEqual(first["connection_id"], second["connection_id"])


if __name__ == "__main__":
    unittest.main()
