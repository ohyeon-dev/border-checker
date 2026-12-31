import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.constants import AWS_REGION_TO_COUNTRY, DEFAULT_DECISION_ORDER, SUPPORTED_DECISIONS
from app.services.derivation import REFERENCE_SETS, find_derivation_problems
from app.services.file_loader import load_cached, load_json_file
from app.services.pack_validation import find_pack_extension_problems, find_rule_set_problems
from app.utils.path_helper import (
    get_policy_pack_path,
    get_policy_packs_root,
    resolve_child_file,
)

DECISION_ALIASES = {
    "allow_with_conditions": "condition_allow",
    "manualReview": "manual_review",
    "manual_Review": "manual_review",
    "conditon_allow": "condition_allow",
}

# Every sub-folder of the policy pack folder that contains this file is a pack.
MANIFEST_FILE = "manifest.json"
PACK_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
COUNTRY_CODE_PATTERN = re.compile(r"^[A-Z]{2}$")
DEFAULT_DISPLAY_ORDER = 1000

# How long a scan of the policy pack folder is reused. Evaluations look up the
# registry twice each; re-reading the folder and every manifest each time cost
# about 0.5 ms per request on a slow disk. A new, removed or edited pack is
# picked up within this many seconds, still without a restart.
REGISTRY_RECHECK_SECONDS = 2.0

# packs root -> (monotonic time of the scan, {pack_id: entry})
_REGISTRY_CACHE: Dict[str, Tuple[float, Dict[str, Dict[str, Any]]]] = {}
_REGISTRY_LOCK = threading.Lock()


def _build_manifest(manifest_path: Path) -> Dict[str, Any]:
    data = load_json_file(manifest_path)
    folder = manifest_path.parent.name
    if not isinstance(data, dict):
        raise ValueError(f"{folder}/{MANIFEST_FILE} must be a JSON object.")

    pack_id = data.get("pack_id")
    if not isinstance(pack_id, str) or not PACK_ID_PATTERN.match(pack_id):
        raise ValueError(
            f"{folder}/{MANIFEST_FILE}: 'pack_id' must be lower-case letters, digits or '_'."
        )
    for key in ("pack_file", "schema_file"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ValueError(f"{folder}/{MANIFEST_FILE}: '{key}' must be a file name.")
    order = data.get("display_order", DEFAULT_DISPLAY_ORDER)
    if isinstance(order, bool) or not isinstance(order, int):
        raise ValueError(f"{folder}/{MANIFEST_FILE}: 'display_order' must be an integer.")
    countries = data.get("countries", [])
    if not isinstance(countries, list) or any(
        not isinstance(item, str) or not (COUNTRY_CODE_PATTERN.match(item) or item in REFERENCE_SETS)
        for item in countries
    ):
        raise ValueError(
            f"{folder}/{MANIFEST_FILE}: 'countries' must list ISO country codes "
            f"(e.g. \"SG\") or shared set names ({', '.join(sorted(REFERENCE_SETS))})."
        )

    return {
        "pack_id": pack_id,
        "directory": folder,
        "display_order": order,
        "default_pack_file": data["pack_file"],
        "default_schema_file": data["schema_file"],
        "countries": list(countries),
        "manifest_path": manifest_path,
    }


def _scan_registry(root: Path) -> Dict[str, Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    for child in root.iterdir():
        manifest_path = child / MANIFEST_FILE
        if child.is_dir() and manifest_path.is_file():
            entries.append(load_cached(manifest_path, "pack_manifest", _build_manifest))

    entries.sort(key=lambda entry: (entry["display_order"], entry["pack_id"]))
    registry: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        if entry["pack_id"] in registry:
            raise ValueError(
                f"Pack id '{entry['pack_id']}' is declared by both "
                f"'{registry[entry['pack_id']]['directory']}' and '{entry['directory']}'."
            )
        registry[entry["pack_id"]] = entry
    return registry


def get_pack_registry(refresh: bool = False) -> Dict[str, Dict[str, Any]]:
    """All packs found under the policy pack folder, in display order.

    The folder and its manifests are scanned again when the last scan is older
    than ``REGISTRY_RECHECK_SECONDS``, so adding a pack folder or editing a
    manifest takes effect without restarting the server.
    """
    root = get_policy_packs_root()
    key = str(root)
    now = time.monotonic()
    if not refresh:
        with _REGISTRY_LOCK:
            cached = _REGISTRY_CACHE.get(key)
        if cached and now - cached[0] < REGISTRY_RECHECK_SECONDS:
            return cached[1]

    if not root.is_dir():
        raise FileNotFoundError("Policy pack folder not found.")
    registry = _scan_registry(root)
    with _REGISTRY_LOCK:
        _REGISTRY_CACHE[key] = (now, registry)
    return registry


def clear_pack_registry_cache() -> None:
    with _REGISTRY_LOCK:
        _REGISTRY_CACHE.clear()


def get_pack_manifest(pack_id: str = "gdpr") -> Dict[str, Any]:
    entry = get_pack_registry().get(pack_id)
    if not entry:
        raise FileNotFoundError(f"Unknown pack id: {pack_id}")
    return entry


def list_supported_pack_ids() -> List[str]:
    return list(get_pack_registry().keys())


def get_pack_location(pack_id: str) -> Dict[str, List[str]]:
    """Countries a pack applies to (from its manifest) and their AWS regions.

    The UI uses the regions to pick the pack when data sits in one of them.
    Shared set names such as ``EU_EEA_COUNTRIES`` are expanded.
    """
    try:
        declared = get_pack_manifest(pack_id).get("countries", [])
    except FileNotFoundError:
        declared = []
    countries: List[str] = []
    for item in declared:
        for code in sorted(REFERENCE_SETS[item]) if item in REFERENCE_SETS else [item]:
            if code not in countries:
                countries.append(code)
    regions = [region for region, country in AWS_REGION_TO_COUNTRY.items() if country in countries]
    return {"countries": countries, "regions": regions}


def normalize_decision_name(decision: str) -> str:
    normalized = DECISION_ALIASES.get(decision, decision)
    if normalized not in SUPPORTED_DECISIONS:
        raise ValueError(f"Unsupported decision value: {decision}")
    return normalized


def normalize_pack_decisions(pack_data: Dict[str, Any]) -> Dict[str, Any]:
    supported_decisions = pack_data.get("supported_decisions", DEFAULT_DECISION_ORDER)
    pack_data["supported_decisions"] = [
        normalize_decision_name(decision) for decision in supported_decisions
    ]

    decision_model = pack_data.get("decision_model", {})
    precedence = decision_model.get("precedence", DEFAULT_DECISION_ORDER)
    decision_model["precedence"] = [
        normalize_decision_name(decision) for decision in precedence
    ]
    pack_data["decision_model"] = decision_model

    for rule in pack_data.get("rules", []):
        rule["decision"] = normalize_decision_name(rule["decision"])
        # Some packs (e.g. Korea PIPA) store article numbers as integers; the
        # API schemas expect strings.
        if "article" in rule and not isinstance(rule["article"], str):
            rule["article"] = str(rule["article"])

    return pack_data


def load_pack(
    pack_id: str = "gdpr",
    file_name: Optional[str] = None,
) -> Dict[str, Any]:
    manifest = get_pack_manifest(pack_id)
    target_file = file_name or manifest["default_pack_file"]
    pack_path = resolve_child_file(
        get_policy_pack_path(manifest["directory"]), target_file
    )
    # Parsed, normalized and validated once per file version; the returned
    # object is shared between requests and must not be modified.
    pack_data = load_cached(pack_path, "policy_pack", _build_pack)
    if pack_data["pack_id"] != pack_id:
        raise ValueError(
            f"Pack file declares pack_id '{pack_data['pack_id']}' but its manifest says '{pack_id}'."
        )
    return pack_data


def _build_pack(pack_path: Path) -> Dict[str, Any]:
    pack_data = load_json_file(pack_path)

    if not isinstance(pack_data, dict):
        raise ValueError("Policy pack must be a JSON object.")

    normalized_pack = normalize_pack_decisions(pack_data)
    validate_pack_structure(normalized_pack)
    return normalized_pack


def load_input_schema(
    pack_id: str = "gdpr",
    schema_file_name: Optional[str] = None,
) -> Dict[str, Any]:
    manifest = get_pack_manifest(pack_id)
    target_file = schema_file_name or manifest["default_schema_file"]
    schema_path = resolve_child_file(
        get_policy_pack_path(manifest["directory"]), target_file
    )
    return load_cached(schema_path, "input_schema", _build_input_schema)


def _build_input_schema(schema_path: Path) -> Dict[str, Any]:
    schema_data = load_json_file(schema_path)

    if not isinstance(schema_data, dict):
        raise ValueError("Input schema must be a JSON object.")

    # A broken derivation would otherwise surface as a crash or, worse, as a
    # derived field that is silently missing during an evaluation.
    problems = find_derivation_problems(schema_data)
    aliases = schema_data.get("cloud_fact_aliases", {})
    if not isinstance(aliases, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) for key, value in aliases.items()
    ):
        problems.append("'cloud_fact_aliases' must map cloud fact names to field names")
    if problems:
        raise ValueError(f"Invalid input schema {schema_path.name}: {'; '.join(problems[:5])}")

    return schema_data


def load_gdpr_pack(file_name: str = "gdpr_pack_v3.json") -> Dict[str, Any]:
    return load_pack(pack_id="gdpr", file_name=file_name)


def validate_pack_structure(pack_data: Dict[str, Any]) -> None:
    required_top_keys = [
        "pack_id",
        "pack_name",
        "jurisdiction",
        "version",
        "description",
        "supported_decisions",
        "decision_model",
        "source_references",
        "assumptions",
        "limitations",
        "disclaimer",
        "review_guidance",
        "sample_scenarios",
        "rules",
    ]

    missing_keys = [key for key in required_top_keys if key not in pack_data]
    if missing_keys:
        raise ValueError(f"Missing required pack keys: {', '.join(missing_keys)}")

    if not isinstance(pack_data["rules"], list):
        raise ValueError("'rules' must be a list")

    if not isinstance(pack_data["decision_model"].get("precedence", []), list):
        raise ValueError("'decision_model.precedence' must be a list")

    for idx, rule in enumerate(pack_data["rules"]):
        validate_rule_structure(rule, idx)

    # Duplicate rule ids and malformed conditions would otherwise only show up
    # as a rule that silently never fires (or as an error in the middle of an
    # evaluation), so they are rejected when the pack is loaded.
    rule_problems = find_rule_set_problems(pack_data["rules"])
    if rule_problems:
        raise ValueError(f"Invalid policy pack rules: {'; '.join(rule_problems[:5])}")

    extension_problems = find_pack_extension_problems(pack_data)
    if extension_problems:
        raise ValueError(f"Invalid policy pack: {'; '.join(extension_problems[:5])}")


def validate_rule_structure(rule: Dict[str, Any], idx: int) -> None:
    required_rule_keys = [
        "rule_id",
        "article",
        "title",
        "category",
        "priority",
        "decision",
        "when",
        "required_evidence",
        "required_actions",
        "message",
        "references",
    ]

    missing_keys = [key for key in required_rule_keys if key not in rule]
    if missing_keys:
        raise ValueError(
            f"Rule at index {idx} is missing keys: {', '.join(missing_keys)}"
        )


def collect_covered_categories(pack_data: Dict[str, Any]) -> List[str]:
    seen = set()
    categories: List[str] = []

    for rule in pack_data.get("rules", []):
        category = rule.get("category")
        if category and category not in seen:
            seen.add(category)
            categories.append(category)

    return categories


def get_pack_summary(pack_data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "pack_id": pack_data["pack_id"],
        "pack_name": pack_data["pack_name"],
        "jurisdiction": pack_data["jurisdiction"],
        "version": pack_data["version"],
        "description": pack_data["description"],
        "rule_count": len(pack_data["rules"]),
        "supported_decisions": pack_data["supported_decisions"],
        "covered_categories": collect_covered_categories(pack_data),
        "disclaimer": pack_data["disclaimer"],
        **get_pack_location(pack_data["pack_id"]),
    }


def get_pack_detail(pack_data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "pack_id": pack_data["pack_id"],
        "pack_name": pack_data["pack_name"],
        "jurisdiction": pack_data["jurisdiction"],
        "version": pack_data["version"],
        "description": pack_data["description"],
        "supported_decisions": pack_data["supported_decisions"],
        "decision_model": pack_data["decision_model"],
        "source_references": pack_data["source_references"],
        "assumptions": pack_data["assumptions"],
        "limitations": pack_data["limitations"],
        "disclaimer": pack_data["disclaimer"],
        "rule_count": len(pack_data["rules"]),
        "covered_categories": collect_covered_categories(pack_data),
        "review_guidance": pack_data["review_guidance"],
        "sample_scenarios": pack_data["sample_scenarios"],
    }


def get_all_rules(pack_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    return pack_data["rules"]


def get_rule_by_id(pack_data: Dict[str, Any], rule_id: str) -> Optional[Dict[str, Any]]:
    for rule in pack_data["rules"]:
        if rule["rule_id"] == rule_id:
            return rule
    return None
