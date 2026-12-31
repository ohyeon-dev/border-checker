"""Loading backend/.env (app.core.settings.load_env_file).

The setup guide says to copy .env.example to .env. That file is full of empty
lines like ``AWS_PROFILE=``. Loaded as empty strings they broke every AWS call
(boto3 raises ProfileNotFound for an empty profile name), so empty lines must
count as "not set".
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.core.settings import load_env_file

BACKEND_ROOT = Path(__file__).resolve().parents[1]
ENV_EXAMPLE = BACKEND_ROOT / ".env.example"


class LoadEnvFileTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        # Keep the rest of the environment (Windows needs it for SSL), but
        # start without any variable the files below could set.
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        from dotenv import dotenv_values

        names = set(dotenv_values(ENV_EXAMPLE)) | {
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_DEFAULT_PROFILE",
        }
        for name in names:
            os.environ.pop(name, None)

    def _write(self, text: str) -> Path:
        path = Path(self._dir.name) / ".env"
        path.write_text(text, encoding="utf-8")
        return path

    def test_empty_lines_are_not_set(self):
        path = self._write("AWS_PROFILE=\nBORDER_CHECKER_AWS_PRINCIPAL_ARN=   \nAWS_REGION=ap-southeast-2\n")
        loaded = load_env_file(path)
        self.assertEqual(loaded, ["AWS_REGION"])
        self.assertNotIn("AWS_PROFILE", os.environ)
        self.assertNotIn("BORDER_CHECKER_AWS_PRINCIPAL_ARN", os.environ)
        self.assertEqual(os.environ["AWS_REGION"], "ap-southeast-2")

    def test_real_environment_wins(self):
        os.environ["AWS_REGION"] = "us-east-1"
        path = self._write("AWS_REGION=ap-southeast-2\n")
        self.assertEqual(load_env_file(path), [])
        self.assertEqual(os.environ["AWS_REGION"], "us-east-1")

    def test_missing_file_is_ignored(self):
        self.assertEqual(load_env_file(Path(self._dir.name) / "nope.env"), [])

    def test_copied_env_example_leaves_aws_usable(self):
        """The exact guide step: copy .env.example to .env, add keys, start."""
        text = ENV_EXAMPLE.read_text(encoding="utf-8")
        text += "\nAWS_ACCESS_KEY_ID=AKIAEXAMPLEEXAMPLE00\nAWS_SECRET_ACCESS_KEY=not-a-real-secret\n"
        load_env_file(self._write(text))
        self.assertNotIn("AWS_PROFILE", os.environ)
        self.assertEqual(os.environ.get("BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY"), "false")
        try:
            import boto3
        except ImportError:
            self.skipTest("boto3 not installed")
        # Creating a client resolves the profile; with AWS_PROFILE="" this
        # raised ProfileNotFound before any network call.
        boto3.session.Session().client("sts", region_name="ap-southeast-2")


if __name__ == "__main__":
    unittest.main()
