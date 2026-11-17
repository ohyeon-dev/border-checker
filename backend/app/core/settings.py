"""Runtime settings read from environment variables.

Everything here has a safe default so the project still starts with no
configuration on a developer machine.
"""

import os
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
    instance role, Azure service principal). The API has no login, so any
    caller could otherwise use the server as a proxy to read the configuration
    of every resource those credentials can reach. It is therefore off unless
    the operator opts in.
    """
    value = os.getenv("BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY", "")
    return value.strip().lower() in _TRUE_VALUES
