"""Audit log: what is recorded, what is never recorded, and tamper evidence."""

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from auth_support import OTHER_USER, TEST_PASSWORD, TEST_USER, authed_client, ensure_user

from app.main import app
from app.services import audit_log, auth, cloud_connections, cloud_evidence
from test_pack_scenarios import load_scenarios

ROLE_ARN = "arn:aws:iam::123456789012:role/BorderCheckerRole-demo"
ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
SESSION_TOKEN = "FwoGZXIvYXdzEXAMPLESESSIONTOKEN"


def scenario_answers(scenario_id="kr-local-processing-secure"):
    base = next(s for s in load_scenarios() if s["scenario_id"] == scenario_id)
    return {key: base[key] for key in ("pack_id", "aws_data", "policy_data")}


class AuditLogTestCase(unittest.TestCase):
    """Each test writes to its own empty log file."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_path = Path(self.temp_dir.name) / "audit_log.jsonl"
        store_path = Path(self.temp_dir.name) / "cloud_connections.json"
        self.patches = [
            patch.dict(os.environ, {audit_log.AUDIT_LOG_FILE_ENV: str(self.log_path)}),
            patch.object(cloud_connections, "STORE_PATH", store_path),
        ]
        for item in self.patches:
            item.start()
        audit_log.reset_cache()
        auth.reset_login_throttle()
        cloud_evidence.clear_evidence()
        self.client = authed_client(TEST_USER)

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        audit_log.reset_cache()
        auth.reset_login_throttle()
        self.temp_dir.cleanup()

    def entries(self, action=None):
        found = audit_log.read_entries(self.log_path)
        return [entry for entry in found if action is None or entry["action"] == action]

    def only(self, action):
        found = self.entries(action)
        self.assertEqual(len(found), 1, f"expected one {action} entry, got {found}")
        return found[0]

    def connected(self):
        started = self.client.post(
            "/api/v1/cloud-connections/aws/start",
            json={"connection_name": "demo", "region": "ap-northeast-2", "bucket_name": "demo-bucket"},
        ).json()
        with patch(
            "app.api.cloud_connections.test_assume_role",
            return_value={"Account": "123456789012", "Arn": ROLE_ARN},
        ):
            self.client.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": started["connection_id"], "role_arn": ROLE_ARN},
            )
        return started


class RecordedEventTests(AuditLogTestCase):
    def test_login_success_failure_and_lock_are_recorded(self):
        ensure_user()
        anonymous = TestClient(app)
        anonymous.post("/api/v1/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD})
        for _ in range(auth.MAX_FAILURES):
            anonymous.post("/api/v1/auth/login", json={"username": TEST_USER, "password": "wrong-password"})
        anonymous.post("/api/v1/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD})

        outcomes = [(entry["outcome"], entry["details"].get("reason")) for entry in self.entries("auth.login")]
        self.assertEqual(
            outcomes,
            [("success", None)] + [("failure", "bad_credentials")] * auth.MAX_FAILURES + [("denied", "locked")],
        )
        self.assertTrue(all(entry["user"] == TEST_USER for entry in self.entries("auth.login")))

    def test_evaluation_records_who_what_and_the_decision(self):
        answers = scenario_answers()
        response = self.client.post("/api/v1/evaluate", json=answers)
        entry = self.only("evaluate.run")
        self.assertEqual(entry["user"], TEST_USER)
        self.assertEqual(entry["outcome"], "success")
        self.assertEqual(entry["details"]["pack_id"], answers["pack_id"])
        self.assertEqual(entry["details"]["final_decision"], response.json()["final_decision"])
        self.assertEqual(
            entry["details"]["triggered_rule_count"], len(response.json()["triggered_rules"])
        )
        # The request id in the response header points at this entry.
        self.assertEqual(entry["request_id"], response.headers["x-request-id"])
        self.assertEqual(entry["client_ip"], "testclient")

    def test_rejected_evaluation_is_recorded_as_failure(self):
        response = self.client.post(
            "/api/v1/evaluate", json={"pack_id": "gdpr", "aws_data": {}, "policy_data": {"lawful_basis": True}}
        )
        self.assertEqual(response.status_code, 400)
        entry = self.only("evaluate.run")
        self.assertEqual((entry["outcome"], entry["details"]["status_code"]), ("failure", 400))

    def test_report_records_every_pack_and_decision(self):
        answers = scenario_answers()
        self.client.post("/api/v1/report", json={"evaluations": [answers, answers]})
        entry = self.only("report.create")
        self.assertEqual(entry["details"]["pack_ids"], [answers["pack_id"]] * 2)
        self.assertEqual(len(entry["details"]["final_decisions"]), 2)

    def test_connection_and_bucket_actions_are_recorded(self):
        started = self.connected()
        with patch(
            "app.api.cloud_discovery.check_s3_bucket",
            return_value={"resource_id": "demo-bucket", "normalized_cloud_data": {"encryption_at_rest": True}},
        ), patch(
            "app.api.cloud_discovery.apply_recommended_s3_settings",
            return_value={
                "resource_id": "demo-bucket",
                "normalized_cloud_data": {"encryption_at_rest": True},
                "applied_changes": ["Default encryption: AES256"],
            },
        ):
            body = {"connection_id": started["connection_id"], "bucket_name": "demo-bucket"}
            self.client.post("/api/v1/cloud-discovery/aws/s3/check", json=body)
            self.client.post(
                "/api/v1/cloud-discovery/aws/s3/apply-recommended-settings",
                json={**body, "apply_tags": False},
            )

        start = self.only("cloud_connection.start")
        self.assertEqual(start["details"]["connection_id"], started["connection_id"])
        complete = self.only("cloud_connection.complete")
        self.assertEqual((complete["outcome"], complete["details"]["role_arn"]), ("success", ROLE_ARN))
        check = self.only("cloud.s3_check")
        self.assertEqual(check["details"]["method"], "iam_role")
        self.assertRegex(check["details"]["cloud_evidence_id"], r"^[0-9a-f-]{36}$")
        apply = self.only("cloud.s3_apply")
        self.assertEqual(
            apply["details"]["selected"], ["encryption", "public_access_block", "secure_transport_policy"]
        )
        self.assertEqual(apply["details"]["applied_changes"], ["Default encryption: AES256"])

    def test_using_someone_elses_connection_is_recorded_as_an_ownership_denial(self):
        started = self.connected()
        other = authed_client(OTHER_USER)
        with patch("app.api.cloud_discovery.check_s3_bucket") as check:
            response = other.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": started["connection_id"], "bucket_name": "demo-bucket"},
            )
            missing = other.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": "123e4567-e89b-42d3-a456-426614174000", "bucket_name": "demo-bucket"},
            )
        check.assert_not_called()
        # The caller sees the same answer either way...
        self.assertEqual(response.json(), missing.json())
        # ...but the log tells them apart.
        denied, not_found = self.entries("cloud.s3_check")[-2:]
        self.assertEqual((denied["user"], denied["outcome"], denied["details"]["reason"]), (OTHER_USER, "denied", "not_owner"))
        self.assertEqual(not_found["outcome"], "failure")
        self.assertNotIn("reason", not_found["details"])

    def test_using_someone_elses_cloud_check_is_recorded_as_an_ownership_denial(self):
        record = cloud_evidence.store_evidence("aws", "bucket", {"encryption_at_rest": True}, "test", owner=TEST_USER)
        other = authed_client(OTHER_USER)
        other.post("/api/v1/evaluate", json={**scenario_answers(), "cloud_evidence_id": record["evidence_id"]})
        entry = self.only("evaluate.run")
        self.assertEqual((entry["outcome"], entry["details"]["reason"]), ("denied", "not_owner"))

    def test_live_discovery_attempts_are_recorded_even_when_refused(self):
        self.client.post(
            "/api/v1/cloud-discovery/aws",
            json={"resource_type": "s3_bucket", "resource_id": "some-bucket", "mode": "live"},
        )
        entry = self.only("cloud.discovery_live")
        self.assertEqual((entry["outcome"], entry["details"]["status_code"]), ("denied", 403))

    def test_read_only_calls_are_not_recorded(self):
        self.client.get("/api/v1/packs")
        self.client.get("/api/v1/packs/gdpr/form")
        self.client.post("/api/v1/merge", json=scenario_answers())
        self.assertEqual(self.entries(), [])


class SecretsAreNeverWrittenTests(AuditLogTestCase):
    def test_passwords_tokens_and_aws_keys_do_not_reach_the_log(self):
        ensure_user()
        anonymous = TestClient(app)
        login = anonymous.post("/api/v1/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD})
        anonymous.post("/api/v1/auth/login", json={"username": TEST_USER, "password": "typo-" + TEST_PASSWORD})
        started = self.client.post("/api/v1/cloud-connections/aws/start", json={"connection_name": "demo"}).json()
        with patch(
            "app.api.cloud_discovery.check_s3_bucket_with_access_keys",
            return_value={"resource_id": "demo-bucket", "normalized_cloud_data": {}},
        ):
            self.client.post(
                "/api/v1/cloud-discovery/aws/s3/check-with-keys",
                json={
                    "access_key_id": ACCESS_KEY_ID,
                    "secret_access_key": SECRET_ACCESS_KEY,
                    "session_token": SESSION_TOKEN,
                    "bucket_name": "demo-bucket",
                },
            )

        text = self.log_path.read_text(encoding="utf-8")
        self.assertIn("cloud.s3_check", text)
        for secret in (
            TEST_PASSWORD,
            login.json()["access_token"],
            SECRET_ACCESS_KEY,
            SESSION_TOKEN,
            ACCESS_KEY_ID,
            started["external_id"],
        ):
            self.assertNotIn(secret, text)

    def test_only_short_plain_values_are_kept(self):
        entry = audit_log.record(
            "test.event",
            TEST_USER,
            "success",
            long_text="x" * 1000,
            many=list(range(100)),
            nested={"secret": "value"},
            obj=object(),
        )
        self.assertEqual(len(entry["details"]["long_text"]), audit_log.MAX_TEXT_LENGTH)
        self.assertEqual(len(entry["details"]["many"]), audit_log.MAX_LIST_ITEMS)
        self.assertNotIn("nested", entry["details"])
        self.assertNotIn("obj", entry["details"])


class TamperEvidenceTests(AuditLogTestCase):
    def write_some(self, count=5):
        for index in range(count):
            audit_log.record("test.event", TEST_USER, "success", index=index)

    def rewrite(self, transform):
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        self.log_path.write_text("\n".join(transform(lines)) + "\n", encoding="utf-8")

    def test_untouched_log_verifies(self):
        self.write_some()
        self.assertEqual(audit_log.verify_chain(self.log_path), [])
        entries = self.entries()
        self.assertEqual([entry["seq"] for entry in entries], [1, 2, 3, 4, 5])
        self.assertEqual(entries[0]["prev_hash"], audit_log.GENESIS_HASH)

    def test_editing_an_entry_is_detected(self):
        self.write_some()

        def change_outcome(lines):
            entry = json.loads(lines[2])
            entry["outcome"] = "failure"
            lines[2] = json.dumps(entry, ensure_ascii=False)
            return lines

        self.rewrite(change_outcome)
        problems = audit_log.verify_chain(self.log_path)
        self.assertTrue(any(problem.startswith("line 3: content") for problem in problems), problems)

    def test_editing_and_rehashing_an_entry_is_still_detected(self):
        """Recomputing the edited entry's own hash breaks the next link."""
        self.write_some()

        def forge(lines):
            entry = json.loads(lines[2])
            entry["user"] = OTHER_USER
            entry["hash"] = audit_log.entry_hash(entry)
            lines[2] = json.dumps(entry, ensure_ascii=False)
            return lines

        self.rewrite(forge)
        problems = audit_log.verify_chain(self.log_path)
        self.assertTrue(any(problem.startswith("line 4: previous-hash") for problem in problems), problems)

    def test_deleting_an_entry_is_detected(self):
        self.write_some()
        self.rewrite(lambda lines: lines[:2] + lines[3:])
        problems = audit_log.verify_chain(self.log_path)
        self.assertTrue(any(problem.startswith("line 3:") for problem in problems), problems)

    def test_deleting_an_entry_and_relinking_the_next_one_is_detected(self):
        """Each hash covers prev_hash, so pointing entry 4 at entry 2 changes
        entry 4's own hash."""
        self.write_some()

        def delete_and_relink(lines):
            second = json.loads(lines[1])
            fourth = json.loads(lines[3])
            fourth["prev_hash"] = second["hash"]
            lines[3] = json.dumps(fourth, ensure_ascii=False)
            return lines[:2] + lines[3:]

        self.rewrite(delete_and_relink)
        problems = audit_log.verify_chain(self.log_path)
        self.assertTrue(any(problem.startswith("line 3: content") for problem in problems), problems)

    def test_reordering_entries_is_detected(self):
        self.write_some()
        self.rewrite(lambda lines: [lines[0], lines[2], lines[1]] + lines[3:])
        self.assertNotEqual(audit_log.verify_chain(self.log_path), [])

    def test_chain_continues_after_a_restart(self):
        self.write_some(2)
        audit_log.reset_cache()  # as if the server restarted
        self.write_some(2)
        self.assertEqual(audit_log.verify_chain(self.log_path), [])
        self.assertEqual(self.entries()[-1]["seq"], 4)

    def test_concurrent_writes_keep_the_chain_intact(self):
        threads = [threading.Thread(target=self.write_some, args=(10,)) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(self.entries()), 80)
        self.assertEqual(audit_log.verify_chain(self.log_path), [])

    def test_a_log_that_cannot_be_written_does_not_break_the_request(self):
        with patch.dict(os.environ, {audit_log.AUDIT_LOG_FILE_ENV: self.temp_dir.name}):
            audit_log.reset_cache()
            with self.assertLogs("border_checker.audit", level="ERROR"):
                response = self.client.post("/api/v1/evaluate", json=scenario_answers())
        self.assertEqual(response.status_code, 200)


class AuditLogApiTests(AuditLogTestCase):
    def test_users_see_only_their_own_entries_newest_first(self):
        other = authed_client(OTHER_USER)
        answers = scenario_answers()
        self.client.post("/api/v1/evaluate", json=answers)
        other.post("/api/v1/evaluate", json=answers)
        self.client.post("/api/v1/report", json={"evaluations": [answers]})

        mine = self.client.get("/api/v1/audit-logs").json()
        self.assertEqual([entry["action"] for entry in mine], ["report.create", "evaluate.run"])
        self.assertTrue(all(entry["user"] == TEST_USER for entry in mine))
        self.assertNotIn("hash", mine[0])

        theirs = other.get("/api/v1/audit-logs").json()
        self.assertEqual([entry["user"] for entry in theirs], [OTHER_USER])

    def test_limit_is_applied_and_bounded(self):
        for _ in range(3):
            self.client.post("/api/v1/evaluate", json=scenario_answers())
        self.assertEqual(len(self.client.get("/api/v1/audit-logs?limit=2").json()), 2)
        self.assertEqual(self.client.get("/api/v1/audit-logs?limit=0").status_code, 422)
        self.assertEqual(self.client.get("/api/v1/audit-logs?limit=500").status_code, 422)

    def test_requires_login(self):
        self.assertEqual(TestClient(app).get("/api/v1/audit-logs").status_code, 401)


if __name__ == "__main__":
    unittest.main()
