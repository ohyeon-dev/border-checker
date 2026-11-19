"""Printable report: content, escaping of user text, and consistency with
the evaluation engine."""

import copy
import re
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.services.cloud_evidence import clear_evidence
from app.services.evaluation_pipeline import run_evaluation
from app.services.report_service import build_fingerprint, render_report_html

from test_pack_scenarios import load_scenarios


def scenario(scenario_id):
    return copy.deepcopy(next(s for s in load_scenarios() if s["scenario_id"] == scenario_id))


def item(base):
    return {
        "pack_id": base["pack_id"],
        "aws_data": base["aws_data"],
        "policy_data": base["policy_data"],
    }


def fingerprint_in(html):
    return re.search(r"[0-9a-f]{64}", html).group(0)


class ReportApiTests(unittest.TestCase):
    def setUp(self):
        clear_evidence()
        self.client = TestClient(app)

    def test_report_covers_sender_and_recipient_packs(self):
        response = self.client.post(
            "/api/v1/report",
            json={
                "evaluations": [
                    item(scenario("kr-to-sa-https-not-enforced")),
                    item(scenario("saudi-in-country-hosting")),
                ]
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["content-type"].startswith("text/html"))
        html = response.text
        self.assertIn("Korea PIPA", html)
        self.assertIn("Saudi PDPL", html)
        self.assertIn("조건부 허용 (condition_allow)", html)
        self.assertIn("허용 (allow)", html)
        self.assertIn("pipa-art-29-baseline-security-gap", html)
        self.assertIn("법률 자문이 아닙니다", html)

    def test_user_text_is_escaped_and_scripts_are_forbidden(self):
        base = scenario("kr-local-processing-secure")
        base["policy_data"]["dataset_name"] = '<script>alert("x")</script><img src=x onerror=alert(1)>'
        response = self.client.post(
            "/api/v1/report",
            json={"title": "<b>제목</b>", "evaluations": [item(base)]},
        )
        self.assertEqual(response.status_code, 200)
        html = response.text
        self.assertNotIn("<script", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("<b>제목</b>", html)
        self.assertIn("&lt;script&gt;", html)
        # Second layer: even if escaping were missed, the browser may not run scripts.
        policy = "default-src 'none'; style-src 'unsafe-inline'"
        self.assertEqual(response.headers["content-security-policy"], policy)
        self.assertIn(policy, html)
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")

    def test_report_decision_always_matches_the_engine(self):
        for base in load_scenarios():
            with self.subTest(pack=base["pack_id"], scenario=base["scenario_id"]):
                expected = run_evaluation(base["pack_id"], base["aws_data"], base["policy_data"])
                html = render_report_html([expected])
                self.assertIn(f"({expected['final_decision']})", html)
                for rule in expected["triggered_rules"]:
                    self.assertIn(rule["rule_id"], html)

    def test_fingerprint_is_stable_and_changes_with_the_input(self):
        base = scenario("kr-local-processing-secure")
        first = self.client.post("/api/v1/report", json={"evaluations": [item(base)]}).text
        second = self.client.post("/api/v1/report", json={"evaluations": [item(base)]}).text
        self.assertEqual(fingerprint_in(first), fingerprint_in(second))

        base["aws_data"]["encryption_in_transit"] = False
        changed = self.client.post("/api/v1/report", json={"evaluations": [item(base)]}).text
        self.assertNotEqual(fingerprint_in(first), fingerprint_in(changed))

        result = run_evaluation(base["pack_id"], base["aws_data"], base["policy_data"])
        self.assertEqual(build_fingerprint([result]), fingerprint_in(changed))

    def test_report_uses_server_side_cloud_evidence(self):
        with patch(
            "app.api.cloud_discovery.check_s3_bucket_with_access_keys",
            return_value={
                "resource_id": "demo-bucket",
                "normalized_cloud_data": {
                    "current_region": "ap-northeast-2",
                    "encryption_at_rest": True,
                    "encryption_in_transit": False,
                    "access_control_in_place": True,
                },
            },
        ):
            evidence_id = self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check-with-keys",
                json={
                    "access_key_id": "AKIAIOSFODNN7EXAMPLE",
                    "secret_access_key": "secret",
                    "bucket_name": "demo-bucket",
                },
            ).json()["cloud_evidence_id"]

        response = self.client.post(
            "/api/v1/report",
            json={
                "evaluations": [item(scenario("kr-local-processing-secure"))],
                "cloud_evidence_id": evidence_id,
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("서버가 직접 조회한 결과", response.text)
        self.assertIn("demo-bucket", response.text)
        self.assertIn("조건부 허용 (condition_allow)", response.text)

    def test_invalid_requests(self):
        base = item(scenario("kr-local-processing-secure"))
        cases = [
            ({"evaluations": []}, 422),
            ({"evaluations": [base] * 6}, 422),
            ({"evaluations": [{**base, "pack_id": "nope"}]}, 404),
            ({"evaluations": [{"pack_id": "gdpr", "aws_data": {}, "policy_data": {}}]}, 400),
            ({"evaluations": [base], "title": "x" * 200}, 422),
        ]
        for body, status in cases:
            with self.subTest(status=status, keys=sorted(body)):
                self.assertEqual(self.client.post("/api/v1/report", json=body).status_code, status)


if __name__ == "__main__":
    unittest.main()
