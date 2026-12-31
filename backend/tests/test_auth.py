"""Login, access tokens, and per-user ownership of connections and cloud checks."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from auth_support import OTHER_USER, TEST_PASSWORD, TEST_USER, auth_headers, authed_client, ensure_user

from app.api.auth import LOGIN_FAILED_DETAIL
from app.core.auth import UNAUTHORIZED_DETAIL
from app.main import app
from app.services import auth, cloud_connections, cloud_evidence
from app.services.cloud_connections import CONNECTION_NOT_FOUND
from test_pack_scenarios import load_scenarios

ROLE_ARN = "arn:aws:iam::123456789012:role/BorderCheckerRole-demo"
ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
PUBLIC_PATHS = {"/", "/health", "/api/v1/auth/login"}


def anonymous_client() -> TestClient:
    return TestClient(app)


class LoginRequiredTests(unittest.TestCase):
    def test_every_api_route_except_login_requires_a_token(self):
        """Walks the real route table, so a route added later without the
        login dependency fails this test."""
        client = anonymous_client()
        checked = 0
        for route in app.routes:
            if not isinstance(route, APIRoute) or route.path in PUBLIC_PATHS:
                continue
            if not route.path.startswith("/api/"):
                continue
            path = route.path.replace("{pack_id}", "gdpr").replace("{rule_id}", "x")
            for method in route.methods:
                response = client.request(method, path, json={})
                self.assertEqual(response.status_code, 401, f"{method} {route.path}")
                self.assertEqual(response.headers.get("www-authenticate"), "Bearer")
                checked += 1
        self.assertGreaterEqual(checked, 20)

    def test_health_and_root_stay_open(self):
        client = anonymous_client()
        self.assertEqual(client.get("/health").status_code, 200)
        self.assertEqual(client.get("/").status_code, 200)

    def test_logged_in_user_can_call_the_api(self):
        response = authed_client().get("/api/v1/packs")
        self.assertEqual(response.status_code, 200)

    def test_cors_preflight_allows_the_authorization_header(self):
        response = anonymous_client().options(
            "/api/v1/packs",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("authorization", response.headers["access-control-allow-headers"].lower())
        self.assertNotIn("access-control-allow-credentials", response.headers)


class LoginTests(unittest.TestCase):
    def setUp(self):
        auth.reset_login_throttle()
        ensure_user()
        self.client = anonymous_client()

    def tearDown(self):
        auth.reset_login_throttle()

    def _login(self, username, password):
        return self.client.post(
            "/api/v1/auth/login", json={"username": username, "password": password}
        )

    def test_login_returns_a_token_that_identifies_the_user(self):
        response = self._login(TEST_USER, TEST_PASSWORD)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["username"], TEST_USER)
        self.assertEqual(body["token_type"], "bearer")
        self.assertGreater(body["expires_at"], time.time())

        me = self.client.get(
            "/api/v1/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"}
        )
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json(), {"username": TEST_USER})

    def test_username_is_case_and_space_insensitive(self):
        self.assertEqual(self._login(f"  {TEST_USER.upper()} ", TEST_PASSWORD).status_code, 200)

    def test_wrong_password_and_unknown_user_get_the_same_answer(self):
        wrong = self._login(TEST_USER, "not-the-password")
        unknown = self._login("nobody-here", TEST_PASSWORD)
        malformed = self._login("../etc/passwd", TEST_PASSWORD)
        for response in (wrong, unknown, malformed):
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json()["detail"], LOGIN_FAILED_DETAIL)

    def test_repeated_failures_lock_the_username_even_for_the_right_password(self):
        for _ in range(auth.MAX_FAILURES):
            self.assertEqual(self._login(TEST_USER, "not-the-password").status_code, 401)
        self.assertEqual(self._login(TEST_USER, TEST_PASSWORD).status_code, 429)

        later = time.time() + auth.LOCK_SECONDS + 1
        with patch("app.services.auth.time.time", return_value=later):
            self.assertEqual(self._login(TEST_USER, TEST_PASSWORD).status_code, 200)

    def test_unknown_usernames_are_locked_the_same_way(self):
        """Otherwise the lock would reveal which usernames exist."""
        for _ in range(auth.MAX_FAILURES):
            self._login("nobody-here", "whatever-password")
        self.assertEqual(self._login("nobody-here", "whatever-password").status_code, 429)

    def test_success_resets_the_failure_count(self):
        for _ in range(auth.MAX_FAILURES - 1):
            self._login(TEST_USER, "not-the-password")
        self.assertEqual(self._login(TEST_USER, TEST_PASSWORD).status_code, 200)
        self.assertEqual(self._login(TEST_USER, "not-the-password").status_code, 401)
        self.assertEqual(self._login(TEST_USER, TEST_PASSWORD).status_code, 200)


class TokenTests(unittest.TestCase):
    def setUp(self):
        ensure_user()
        ensure_user(OTHER_USER)
        self.client = anonymous_client()

    def _me(self, token):
        return self.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})

    def test_missing_or_malformed_tokens_are_rejected(self):
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)
        for token in ("", "abc", "a.b.c", "a.b", "..."):
            response = self._me(token)
            self.assertEqual(response.status_code, 401, token)
            self.assertEqual(response.json()["detail"], UNAUTHORIZED_DETAIL)

    def test_changing_the_payload_breaks_the_signature(self):
        token = auth.issue_token(TEST_USER)["access_token"]
        payload_part, signature = token.split(".")
        payload = json.loads(auth._unb64(payload_part))
        payload["sub"] = OTHER_USER
        forged = auth._b64(json.dumps(payload, separators=(",", ":")).encode()) + "." + signature
        self.assertEqual(self._me(forged).status_code, 401)

    def test_token_signed_with_another_key_is_rejected(self):
        with patch.dict(os.environ, {auth.AUTH_SECRET_ENV: "x" * 40}):
            token = auth.issue_token(TEST_USER)["access_token"]
            self.assertEqual(self._me(token).status_code, 200)
        with patch.dict(os.environ, {auth.AUTH_SECRET_ENV: "y" * 40}):
            self.assertEqual(self._me(token).status_code, 401)

    def test_short_secret_is_not_used(self):
        with patch.dict(os.environ, {auth.AUTH_SECRET_ENV: "short"}):
            short_token = auth.issue_token(TEST_USER)["access_token"]
        # Signed with the random process key, not with "short".
        self.assertEqual(self._me(short_token).status_code, 200)
        with patch.object(auth, "_PROCESS_SECRET", b"another-process"):
            self.assertEqual(self._me(short_token).status_code, 401)

    def test_expired_token_is_rejected(self):
        token = auth.issue_token(TEST_USER, now=time.time() - auth.token_ttl_seconds() - 1)
        self.assertEqual(self._me(token["access_token"]).status_code, 401)

    def test_password_change_revokes_earlier_tokens(self):
        username = "rotating-user"
        auth.set_user(username, "first-password-123")
        token = auth.issue_token(username)["access_token"]
        self.assertEqual(self._me(token).status_code, 200)
        auth.set_user(username, "second-password-456")
        self.assertEqual(self._me(token).status_code, 401)
        auth.remove_user(username)

    def test_removed_user_loses_access(self):
        username = "leaving-user"
        auth.set_user(username, "leaving-password-1")
        token = auth.issue_token(username)["access_token"]
        auth.remove_user(username)
        self.assertEqual(self._me(token).status_code, 401)


class UserStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.users_path = Path(self.temp_dir.name) / "users.json"
        self.env = patch.dict(os.environ, {auth.USERS_FILE_ENV: str(self.users_path)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp_dir.cleanup()

    def test_passwords_are_stored_only_as_salted_hashes(self):
        auth.set_user("alice", "alice-password-1")
        auth.set_user("bob", "alice-password-1")
        text = self.users_path.read_text(encoding="utf-8")
        self.assertNotIn("alice-password-1", text)
        stored = json.loads(text)
        self.assertTrue(stored["alice"]["password_hash"].startswith("scrypt$"))
        # Same password, different salt, different hash.
        self.assertNotEqual(stored["alice"]["password_hash"], stored["bob"]["password_hash"])
        self.assertTrue(auth.authenticate("alice", "alice-password-1"))
        self.assertFalse(auth.authenticate("alice", "alice-password-2"))

    def test_invalid_usernames_and_short_passwords_are_refused(self):
        for username in ("ab", "Alice", "-alice", "a/b", "a" * 33, ""):
            with self.assertRaises(ValueError, msg=username):
                auth.set_user(username, "long-enough-password")
        with self.assertRaises(ValueError):
            auth.set_user("alice", "short")
        self.assertEqual(auth.list_users(), [])

    def test_broken_users_file_lets_no_one_in(self):
        self.users_path.write_text("{not json", encoding="utf-8")
        self.assertEqual(auth.list_users(), [])
        self.assertFalse(auth.authenticate("alice", "alice-password-1"))


class OwnershipTests(unittest.TestCase):
    """One user must not be able to use another user's AWS connection or
    stored cloud check, and must not be able to tell that it exists."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        store_path = Path(self.temp_dir.name) / "cloud_connections.json"
        self.store_patch = patch.object(cloud_connections, "STORE_PATH", store_path)
        self.store_patch.start()
        cloud_evidence.clear_evidence()
        self.owner = authed_client(TEST_USER)
        self.other = authed_client(OTHER_USER)

    def tearDown(self):
        self.store_patch.stop()
        self.temp_dir.cleanup()

    def _connected(self):
        started = self.owner.post(
            "/api/v1/cloud-connections/aws/start",
            json={"connection_name": "demo", "region": "ap-northeast-2", "bucket_name": "demo-bucket"},
        ).json()
        with patch(
            "app.api.cloud_connections.test_assume_role",
            return_value={"Account": "123456789012", "Arn": ROLE_ARN},
        ):
            completed = self.owner.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": started["connection_id"], "role_arn": ROLE_ARN},
            )
        self.assertEqual(completed.status_code, 200)
        return started["connection_id"]

    def test_connection_records_its_owner(self):
        connection_id = self._connected()
        record = cloud_connections.get_connection(connection_id, owner=TEST_USER)
        self.assertEqual(record["owner"], TEST_USER)

    def test_other_user_cannot_complete_someone_elses_connection(self):
        started = self.owner.post(
            "/api/v1/cloud-connections/aws/start",
            json={"connection_name": "demo", "region": "ap-northeast-2"},
        ).json()
        with patch("app.api.cloud_connections.test_assume_role") as assume:
            stolen = self.other.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": started["connection_id"], "role_arn": ROLE_ARN},
            )
            missing = self.other.post(
                "/api/v1/cloud-connections/aws/complete",
                json={"connection_id": "123e4567-e89b-42d3-a456-426614174000", "role_arn": ROLE_ARN},
            )
        assume.assert_not_called()
        self.assertEqual(stolen.status_code, 404)
        self.assertEqual(stolen.json(), missing.json())
        # The owner's record was not touched (no role ARN, still pending).
        record = cloud_connections.get_connection(started["connection_id"], owner=TEST_USER)
        self.assertEqual(record["status"], "pending")
        self.assertIsNone(record["role_arn"])

    def test_other_user_cannot_check_or_change_a_bucket_through_someone_elses_connection(self):
        connection_id = self._connected()
        body = {"connection_id": connection_id, "bucket_name": "demo-bucket"}
        with patch("app.api.cloud_discovery.check_s3_bucket") as check, patch(
            "app.api.cloud_discovery.apply_recommended_s3_settings"
        ) as apply:
            check_response = self.other.post("/api/v1/cloud-discovery/aws/s3/check", json=body)
            apply_response = self.other.post(
                "/api/v1/cloud-discovery/aws/s3/apply-recommended-settings", json=body
            )
        check.assert_not_called()
        apply.assert_not_called()
        for response in (check_response, apply_response):
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json()["detail"], CONNECTION_NOT_FOUND)

    def test_owner_can_still_use_the_connection(self):
        connection_id = self._connected()
        with patch(
            "app.api.cloud_discovery.check_s3_bucket",
            return_value={"resource_id": "demo-bucket", "normalized_cloud_data": {"encryption_at_rest": True}},
        ) as check:
            response = self.owner.post(
                "/api/v1/cloud-discovery/aws/s3/check",
                json={"connection_id": connection_id, "bucket_name": "demo-bucket"},
            )
        self.assertEqual(response.status_code, 200)
        check.assert_called_once()

    def test_connections_saved_before_login_existed_are_unreachable(self):
        legacy = cloud_connections.create_aws_connection("old", "ap-northeast-2", owner=TEST_USER)
        store = cloud_connections._read_store()
        del store[legacy["connection_id"]]["owner"]
        cloud_connections._write_store(store)
        with self.assertRaises(ValueError):
            cloud_connections.get_connection(legacy["connection_id"], owner=TEST_USER)
        with self.assertRaises(ValueError):
            cloud_connections.get_connection(legacy["connection_id"], owner="")

    def test_other_user_cannot_use_someone_elses_cloud_check(self):
        with patch(
            "app.api.cloud_discovery.check_s3_bucket_with_access_keys",
            return_value={"resource_id": "demo-bucket", "normalized_cloud_data": {"encryption_at_rest": False}},
        ):
            checked = self.owner.post(
                "/api/v1/cloud-discovery/aws/s3/check-with-keys",
                json={"access_key_id": ACCESS_KEY_ID, "secret_access_key": "secret", "bucket_name": "demo-bucket"},
            )
        evidence_id = checked.json()["cloud_evidence_id"]
        base = next(s for s in load_scenarios() if s["scenario_id"] == "kr-local-processing-secure")
        answers = {key: base[key] for key in ("pack_id", "aws_data", "policy_data")}
        body = {**answers, "cloud_evidence_id": evidence_id}

        self.assertEqual(self.owner.post("/api/v1/evaluate", json=body).status_code, 200)
        stolen = self.other.post("/api/v1/evaluate", json=body)
        missing = self.other.post(
            "/api/v1/evaluate",
            json={**body, "cloud_evidence_id": "123e4567-e89b-42d3-a456-426614174000"},
        )
        self.assertEqual(stolen.status_code, 400)
        self.assertEqual(stolen.json(), missing.json())

        for path, payload in (
            ("/api/v1/merge", body),
            ("/api/v1/report", {"evaluations": [answers], "cloud_evidence_id": evidence_id}),
        ):
            self.assertEqual(self.other.post(path, json=payload).status_code, 400, path)
            self.assertEqual(self.owner.post(path, json=payload).status_code, 200, path)

    def test_evidence_without_an_owner_cannot_be_read(self):
        record = cloud_evidence.store_evidence("aws", "bucket", {"encryption_at_rest": True}, "test", owner=TEST_USER)
        with self.assertRaises(ValueError):
            cloud_evidence.get_evidence(record["evidence_id"], owner=None)
        with self.assertRaises(ValueError):
            cloud_evidence.store_evidence("aws", "bucket", {}, "test", owner="")


if __name__ == "__main__":
    unittest.main()
