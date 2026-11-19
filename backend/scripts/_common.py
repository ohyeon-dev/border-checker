"""Shared helpers for the maintenance scripts in this folder."""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

SAMPLE_INPUTS = BACKEND_ROOT / "sample_inputs"


def configure_output() -> None:
    """Print Korean text correctly on Windows consoles."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8")


def load_all_scenarios() -> List[Dict[str, Any]]:
    """Every executable scenario: the GDPR demo set plus the other packs."""
    scenarios: List[Dict[str, Any]] = []

    demo_path = SAMPLE_INPUTS / "demo_scenarios.json"
    for scenario in json.loads(demo_path.read_text(encoding="utf-8"))["scenarios"]:
        scenarios.append({"pack_id": "gdpr", **scenario})

    pack_path = SAMPLE_INPUTS / "pack_scenarios.json"
    if pack_path.exists():
        scenarios.extend(json.loads(pack_path.read_text(encoding="utf-8"))["scenarios"])

    return scenarios
