"""Build one end-to-end trigger case for every rule.

Usage (from the backend folder):

    python scripts/generate_rule_cases.py            # rewrite sample_inputs/rule_trigger_cases.json
    python scripts/generate_rule_cases.py --check    # only report, do not write

The hand-written scenarios exercise only part of the rules. For each rule this
script starts from a scenario that currently ends in ``allow`` (everything in
order) and searches for the smallest set of answer changes that makes the
rule fire through the real merge -> derive -> evaluate pipeline. The result
reads like "take the compliant baseline, change these one or two answers, and
this rule must fire".

What the generated file is, and is not:

* It proves each rule is reachable end to end and pins today's final decision
  for that input, so later edits to rules or derived fields that change the
  behaviour are noticed (a regression snapshot).
* The expected decisions are recorded from the engine, not judged by a
  person. They do not say the outcome is legally right.

The search is deterministic, so re-running it on unchanged packs produces the
same file.
"""

import argparse
import copy
import json
from itertools import combinations, product
from typing import Any, Dict, Iterable, List, Optional, Tuple

from _common import SAMPLE_INPUTS, configure_output, load_all_scenarios

from app.services.evaluation_service import evaluate_rules
from app.services.merge_service import flatten_input_fields
from app.services.pack_loader import list_supported_pack_ids, load_input_schema, load_pack
from app.services.pack_validation import collect_condition_fields, declared_schema_fields
from app.services.request_merge_service import build_merged_input_from_request

OUTPUT_PATH = SAMPLE_INPUTS / "rule_trigger_cases.json"
REGIONS = ["ap-northeast-2", "eu-central-1", "us-east-1", "sa-east-1", "sa-riyadh-dc", "tw-taipei-dc", "not-a-real-region"]
MAX_CHANGES = 4


def candidate_values(field: str, meta: Dict[str, Any]) -> List[Any]:
    declared = meta.get("type")
    allowed = declared if isinstance(declared, list) else [declared]
    if field in ("current_region", "target_region"):
        return REGIONS
    if "boolean" in allowed:
        return [True, False, None]
    if "enum" in meta:
        values = [value for value in meta["enum"] if value is not None]
        return values + ["unknown", None]
    return []


def apply_changes(scenario: Dict[str, Any], changes: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    aws_data = copy.copy(scenario["aws_data"])
    policy_data = copy.copy(scenario["policy_data"])
    for field, value in changes.items():
        if field in aws_data:
            aws_data[field] = value
        else:
            policy_data[field] = value
    return aws_data, policy_data


def evaluate(pack_id: str, scenario: Dict[str, Any], changes: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    aws_data, policy_data = apply_changes(scenario, changes)
    try:
        merged = build_merged_input_from_request(
            pack_id=pack_id, aws_data=aws_data, policy_data=policy_data
        )
    except ValueError:
        return None
    result = evaluate_rules(merged, load_pack(pack_id))
    result["_merged"] = merged
    return result


def single_changes(scenario: Dict[str, Any], fields: Dict[str, Dict[str, Any]]) -> Iterable[Tuple[str, Any]]:
    current = {**scenario["aws_data"], **scenario["policy_data"]}
    for field in sorted(fields):
        for value in candidate_values(field, fields[field]):
            if current.get(field) is value or (
                type(current.get(field)) is type(value) and current.get(field) == value
            ):
                continue
            yield field, value


def find_drivers(pack_id, scenario, fields, derived_names) -> Dict[str, set]:
    """Which input fields can change which derived field, measured on this base."""
    base = evaluate(pack_id, scenario, {})
    drivers: Dict[str, set] = {name: set() for name in derived_names}
    for field, value in single_changes(scenario, fields):
        result = evaluate(pack_id, scenario, {field: value})
        if result is None:
            continue
        for name in derived_names:
            if result["_merged"].get(name) != base["_merged"].get(name):
                drivers[name].add(field)
    return drivers


def search_rule(pack_id, rule, bases, fields, derived_names, drivers_by_base):
    rule_id = rule["rule_id"]

    def fires(result) -> bool:
        return result is not None and any(
            triggered["rule_id"] == rule_id for triggered in result["triggered_rules"]
        )

    # 0 changes: a baseline already triggers it (the allow paths).
    for base in bases:
        result = evaluate(pack_id, base, {})
        if fires(result):
            return base, {}, result

    # 1 change, any field.
    for base in bases:
        for field, value in single_changes(base, fields):
            result = evaluate(pack_id, base, {field: value})
            if fires(result):
                return base, {field: value}, result

    # 2..MAX_CHANGES changes, limited to fields that matter for this rule:
    # the inputs its condition names plus the inputs that drive the derived
    # fields it names.
    condition_fields = collect_condition_fields(rule["when"])
    for size in range(2, MAX_CHANGES + 1):
        for base in bases:
            relevant = {field for field in condition_fields if field in fields}
            for name in condition_fields & set(derived_names):
                relevant |= drivers_by_base[base["scenario_id"]][name]
            relevant_fields = sorted(relevant)
            current = {**base["aws_data"], **base["policy_data"]}
            for chosen in combinations(relevant_fields, size):
                options = [
                    [value for value in candidate_values(field, fields[field]) if value != current.get(field) or type(value) is not type(current.get(field))]
                    for field in chosen
                ]
                for values in product(*options):
                    changes = dict(zip(chosen, values))
                    result = evaluate(pack_id, base, changes)
                    if fires(result):
                        return base, changes, result
    return None


def build_cases() -> Tuple[List[Dict[str, Any]], List[str]]:
    scenarios = load_all_scenarios()
    cases: List[Dict[str, Any]] = []
    missing: List[str] = []

    for pack_id in list_supported_pack_ids():
        pack = load_pack(pack_id)
        schema = load_input_schema(pack_id)
        fields = flatten_input_fields(schema)
        derived_names = sorted(declared_schema_fields(schema) - set(fields))
        bases = [
            scenario
            for scenario in scenarios
            if scenario["pack_id"] == pack_id and scenario["expected_decision"] == "allow"
        ]
        drivers_by_base = {
            base["scenario_id"]: find_drivers(pack_id, base, fields, derived_names)
            for base in bases
        }

        for rule in pack["rules"]:
            found = search_rule(pack_id, rule, bases, fields, derived_names, drivers_by_base)
            if found is None:
                missing.append(f"{pack_id}: {rule['rule_id']}")
                continue
            base, changes, result = found
            cases.append(
                {
                    "pack_id": pack_id,
                    "rule_id": rule["rule_id"],
                    "rule_decision": rule["decision"],
                    "base_scenario": base["scenario_id"],
                    "changes": changes,
                    "expected_decision": result["final_decision"],
                }
            )
    return cases, missing


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report only, do not write the file")
    args = parser.parse_args()

    cases, missing = build_cases()
    sizes: Dict[int, int] = {}
    for case in cases:
        sizes[len(case["changes"])] = sizes.get(len(case["changes"]), 0) + 1

    print(f"rules with a trigger case: {len(cases)}")
    for size in sorted(sizes):
        print(f"  {size} answer change(s) from an allow baseline: {sizes[size]}")
    for item in missing:
        print(f"  NOT FOUND within {MAX_CHANGES} changes: {item}")

    if not args.check:
        document = {
            "description": (
                "Generated by scripts/generate_rule_cases.py. One end-to-end trigger case per rule: "
                "start from the named allow scenario, apply 'changes', and the rule must fire. "
                "'expected_decision' is recorded from the engine (regression snapshot), not a legal judgement."
            ),
            "cases": cases,
        }
        OUTPUT_PATH.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(f"written: {OUTPUT_PATH.name}")
    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit(main())
