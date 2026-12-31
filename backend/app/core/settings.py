"""Runtime settings read from environment variables.

Everything here has a safe default so the project still starts with no
configuration on a developer machine.
"""

import os
from pathlib import Path
from typing import List

DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:3001",
]

_TRUE_VALUES = {"1", "true", "yes", "on"}


def get_cors_origins() -> List[str]:
    """Browser origins allowed to call the API.

    Set ``BORDER_CHECKER_CORS_ORIGINS`` to a comma-separated list when the
    frontend is served from somewhere other than localhost. A wildcard is
    ignored on purpose: the API can trigger AWS calls, so origins are always
    listed explicitly.
    """
    raw = os.getenv("BORDER_CHECKER_CORS_ORIGINS", "")
    origins = [item.strip().rstrip("/") for item in raw.split(",")]
    origins = [item for item in origins if item and item != "*"]
    return origins or list(DEFAULT_CORS_ORIGINS)


def ambient_live_discovery_enabled() -> bool:
    """Whether ``mode=live`` may use the backend's own cloud credentials.

    ``/cloud-discovery/aws`` and ``/cloud-discovery/azure`` in live mode read
    a resource with whatever credentials the server process has (AWS profile,
    instance role, Azure service principal). Any logged-in user could otherwise
    use the server as a proxy to read the configuration of every resource
    those credentials can reach, not only their own. It is therefore off
    unless the operator opts in.
    """
    value = os.getenv("BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY", "")
    return value.strip().lower() in _TRUE_VALUES


def load_env_file(path: Path) -> List[str]:
    """Load ``backend/.env`` into the process environment.

    Two rules:

    - A variable already set in the real environment wins over the file.
    - An empty line such as ``AWS_PROFILE=`` means "not set", not "set to an
      empty string". The guide says to copy ``.env.example`` to ``.env``, and
      that file has many empty lines. Loaded as empty strings they break
      boto3 (an empty ``AWS_PROFILE`` raises ``ProfileNotFound`` for every AWS
      call) and turn ``os.getenv(name, default)`` into ``""`` instead of the
      default.

    Returns the names that were set. Does nothing if python-dotenv is not
    installed or the file does not exist.
    """
    try:
        from dotenv import dotenv_values
    except ImportError:  # python-dotenv is optional at runtime
        return []
    if not Path(path).is_file():
        return []
    loaded = []
    for name, value in dotenv_values(path).items():
        if value is None or not value.strip() or name in os.environ:
            continue
        os.environ[name] = value
        loaded.append(name)
    return loaded
