"""Print the numbers quoted in the README, straight from the pack files.

Usage (from the backend folder):

    python scripts/pack_report.py

Nothing here is hard-coded: rule counts, decision distribution, lint results,
reachability and scenario coverage are all recomputed from
``policy_packs/`` and ``sample_inputs/`` on every run. The exit code is 1 when
a lint problem, an unreachable rule or a failing scenario is found, so the
script can also be used as a CI gate.
"""

from collections import Counter

import json

from _common import SAMPLE_INPUTS, configure_output, load_all_scenarios

from app.core.constants import DEFAULT_DECISION_ORDER
from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import list_supported_pack_ids, load_input_schema, load_pack
from app.services.pack_validation import find_satisfying_context, lint_pack
from app.services.request_merge_service import build_merged_input_from_request


def percent(part: int, whole: int) -> str:
    return f"{(part / whole * 100):.1f}%" if whole else "-"


def main() -> int:
    configure_output()
    failed = False
    pack_ids = list_supported_pack_ids()
    scenarios = load_all_scenarios()

    totals = Counter()
    decision_totals = Counter()
    triggered_by_pack = {pack_id: set() for pack_id in pack_ids}
    scenario_rows = []

    for scenario in scenarios:
        pack_id = scenario["pack_id"]
        merged = build_merged_input_from_request(
            pack_id=pack_id,
            aws_data=scenario["aws_data"],
            policy_data=scenario["policy_data"],
        )
        result = evaluate_rules(merged, load_pack(pack_id))
        triggered_ids = [rule["rule_id"] for rule in result["triggered_rules"]]
        triggered_by_pack[pack_id].update(triggered_ids)
        ok = result["final_decision"] == scenario["expected_decision"] and all(
            rule_id in triggered_ids for rule_id in scenario.get("expected_rule_ids", [])
        )
        failed = failed or not ok
        scenario_rows.append(
            (pack_id, scenario["scenario_id"], scenario["expected_decision"], result["final_decision"], ok)
        )

    print("## Policy packs\n")
    print("| pack | version | rules | deny | manual_review | condition_allow | allow | categories | input fields (auto/semi/manual) | derived | lint problems | reachable rules | rules hit by scenarios |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")

    for pack_id in pack_ids:
        pack = load_pack(pack_id)
        schema = load_input_schema(pack_id)
        rules = pack["rules"]
        decisions = Counter(rule["decision"] for rule in rules)
        categories = {rule["category"] for rule in rules}
        groups = schema["groups"]
        collected = groups["collected_fields"]
        auto, semi = len(collected.get("auto", {})), len(collected.get("semi_auto", {}))
        manual, derived = len(groups["manual_context_fields"]), len(groups["derived_fields"])

        problems = lint_pack(pack, schema)
        unreachable = [rule["rule_id"] for rule in rules if find_satisfying_context(rule["when"]) is None]
        hit = len(triggered_by_pack[pack_id] & {rule["rule_id"] for rule in rules})
        failed = failed or bool(problems) or bool(unreachable)

        totals.update(rules=len(rules), inputs=auto + semi + manual, derived=derived, hit=hit, problems=len(problems), unreachable=len(unreachable))
        decision_totals.update(decisions)

        print(
            f"| {pack_id} | {pack['version']} | {len(rules)} | "
            + " | ".join(str(decisions.get(decision, 0)) for decision in DEFAULT_DECISION_ORDER)
            + f" | {len(categories)} | {auto + semi + manual} ({auto}/{semi}/{manual}) | {derived} | {len(problems)} | "
            f"{len(rules) - len(unreachable)}/{len(rules)} | {hit}/{len(rules)} ({percent(hit, len(rules))}) |"
        )
        for problem in problems:
            print(f"<!-- lint: {pack_id}: {problem} -->")
        for rule_id in unreachable:
            print(f"<!-- unreachable: {pack_id}: {rule_id} -->")

    total_rules = totals["rules"]
    print(
        f"| **total** | | **{total_rules}** | "
        + " | ".join(f"{decision_totals.get(decision, 0)}" for decision in DEFAULT_DECISION_ORDER)
        + f" | | {totals['inputs']} | {totals['derived']} | {totals['problems']} | "
        f"{total_rules - totals['unreachable']}/{total_rules} | {totals['hit']}/{total_rules} ({percent(totals['hit'], total_rules)}) |"
    )

    print("\nDecision share of all rules: " + ", ".join(
        f"{decision} {percent(decision_totals.get(decision, 0), total_rules)}" for decision in DEFAULT_DECISION_ORDER
    ))

    print("\n## Scenarios\n")
    print("| pack | scenario | expected | actual | result |")
    print("|---|---|---|---|---|")
    for pack_id, scenario_id, expected, actual, ok in scenario_rows:
        print(f"| {pack_id} | {scenario_id} | {expected} | {actual} | {'pass' if ok else 'FAIL'} |")
    passed = sum(1 for row in scenario_rows if row[4])
    print(f"\nScenarios passed: {passed}/{len(scenario_rows)}")

    cases_path = SAMPLE_INPUTS / "rule_trigger_cases.json"
    if cases_path.exists():
        cases = json.loads(cases_path.read_text(encoding="utf-8"))["cases"]
        known = {
            (pack_id, rule["rule_id"])
            for pack_id in pack_ids
            for rule in load_pack(pack_id)["rules"]
        }
        covered = {(case["pack_id"], case["rule_id"]) for case in cases} & known
        print(
            f"Rules with an end-to-end trigger case: {len(covered)}/{len(known)} "
            f"({percent(len(covered), len(known))})"
        )
        failed = failed or covered != known

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
