"""Logged-in API clients for tests.

Every ``/api/v1`` route except login requires a token, so API tests use
``authed_client()`` instead of ``TestClient(app)``. Test users live in a
temporary folder, and so does the audit log; nothing is written to
``backend/data/``.
"""

import atexit
import os
import shutil
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from app.services import audit_log, auth

TEST_USER = "tester"
OTHER_USER = "intruder"
TEST_PASSWORD = "correct-horse-battery"

_users_dir = tempfile.mkdtemp(prefix="border-checker-test-users-")
atexit.register(shutil.rmtree, _users_dir, ignore_errors=True)
TEST_USERS_FILE = str(Path(_users_dir) / "users.json")
os.environ[auth.USERS_FILE_ENV] = TEST_USERS_FILE
TEST_AUDIT_LOG_FILE = str(Path(_users_dir) / "audit_log.jsonl")
os.environ[audit_log.AUDIT_LOG_FILE_ENV] = TEST_AUDIT_LOG_FILE

_created: set = set()


def ensure_user(username: str = TEST_USER, password: str = TEST_PASSWORD) -> None:
    if os.environ.get(auth.USERS_FILE_ENV) != TEST_USERS_FILE:
        os.environ[auth.USERS_FILE_ENV] = TEST_USERS_FILE
    if username not in _created or username not in auth.list_users():
        auth.set_user(username, password)
        _created.add(username)


def auth_headers(username: str = TEST_USER) -> dict:
    ensure_user(username)
    return {"Authorization": f"Bearer {auth.issue_token(username)['access_token']}"}


def authed_client(username: str = TEST_USER) -> TestClient:
    return TestClient(app, headers=auth_headers(username))
