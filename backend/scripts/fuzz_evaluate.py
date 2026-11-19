"""Randomised (fuzz) check of the whole evaluation pipeline.

Usage (from the backend folder):

    python scripts/fuzz_evaluate.py                 # 2,000 random inputs per pack
    python scripts/fuzz_evaluate.py --iterations 10000 --seed 7

For each pack this builds random but type-correct answers from the pack's own
input schema (true / false / unknown for yes-no questions, the listed enum
values for choices, a mix of known and unknown regions), sends them through
the real merge + derive + evaluate path and checks properties that must hold
for *any* input:

* the engine never crashes;
* the final decision is one of the four grades;
* the final decision equals the strictest decision among the triggered rules
  (``deny > manual_review > condition_allow > allow``);
* when no rule triggers, the result is ``manual_review`` and never ``allow``;
* the response matches the API response model.

It also reports how many distinct rules fired at least once, which shows that
rules are reachable through the real pipeline and not only on paper.
The random generator is seeded, so a run can be reproduced exactly.
"""

import argparse
import random
from typing import Any, Dict, List, Set, Tuple

from _common import configure_output

from app.core.constants import DEFAULT_DECISION_ORDER
from app.schemas.evaluation import FinalEvaluationResponse
from app.services.evaluation_service import evaluate_rules
from app.services.merge_service import flatten_input_fields, merge_inputs
from app.services.pack_loader import list_supported_pack_ids, load_input_schema, load_pack

REGIONS = [
    "ap-northeast-2",
    "ap-northeast-1",
    "eu-central-1",
    "eu-west-1",
    "us-east-1",
    "sa-east-1",
    "sa-riyadh-dc",
    "tw-taipei-dc",
    "ap-east-2",
    "not-a-real-region",
]
EXTRA_STRINGS = ["unknown", ""]


def random_value(field: str, meta: Dict[str, Any], rng: random.Random) -> Any:
    declared = meta.get("type")
    allowed = declared if isinstance(declared, list) else [declared]
    nullable = "null" in allowed

    if field in ("current_region", "target_region"):
        return rng.choice(REGIONS)

    if "boolean" in allowed:
        return rng.choice([True, False, None] if nullable else [True, False])

    if "enum" in meta:
        choices = [value for value in meta["enum"] if value is not None]
        choices += EXTRA_STRINGS  # values a UI could also send
        if nullable:
            choices.append(None)
        return rng.choice(choices)

    return rng.choice(["sample-value", None] if nullable else ["sample-value"])


def random_input(schema: Dict[str, Any], rng: random.Random) -> Dict[str, Any]:
    return {
        field: random_value(field, meta, rng)
        for field, meta in flatten_input_fields(schema).items()
    }


def check_result(result: Dict[str, Any], rule_count: int) -> List[str]:
    """Return the list of violated properties (empty when everything holds)."""
    violations: List[str] = []
    final_decision = result["final_decision"]
    triggered = result["triggered_rules"]
    trace = result["evaluation_trace"]

    if final_decision not in DEFAULT_DECISION_ORDER:
        violations.append(f"unknown decision {final_decision!r}")

    if triggered:
        strictest = min(
            (rule["decision"] for rule in triggered),
            key=DEFAULT_DECISION_ORDER.index,
        )
        if final_decision != strictest:
            violations.append(
                f"final decision {final_decision} is not the strictest triggered ({strictest})"
            )
    elif final_decision != "manual_review":
        violations.append("no rule triggered but the result is not manual_review")

    if trace["matched_rule_count"] != len(triggered):
        violations.append("matched_rule_count does not match triggered_rules")
    if trace["evaluated_rule_count"] != rule_count:
        violations.append("not every rule was evaluated")

    try:
        FinalEvaluationResponse.model_validate(result)
    except Exception as error:  # pydantic.ValidationError
        violations.append(f"response model mismatch: {error}")

    return violations


def run_fuzz(pack_id: str, iterations: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(f"{seed}:{pack_id}")
    pack = load_pack(pack_id)
    schema = load_input_schema(pack_id)
    rule_ids = [rule["rule_id"] for rule in pack["rules"]]

    fired: Set[str] = set()
    decisions = {decision: 0 for decision in DEFAULT_DECISION_ORDER}
    failures: List[Tuple[Dict[str, Any], List[str]]] = []

    for _ in range(iterations):
        answers = random_input(schema, rng)
        try:
            merged = merge_inputs(schema, {}, answers)
            result = evaluate_rules(merged, pack)
        except Exception as error:  # any crash is a finding
            failures.append((answers, [f"crash: {type(error).__name__}: {error}"]))
            continue

        violations = check_result(result, len(rule_ids))
        if violations:
            failures.append((answers, violations))
        decisions[result["final_decision"]] += 1
        fired.update(rule["rule_id"] for rule in result["triggered_rules"])

    return {
        "pack_id": pack_id,
        "iterations": iterations,
        "rule_count": len(rule_ids),
        "fired_rule_ids": fired,
        "never_fired": [rule_id for rule_id in rule_ids if rule_id not in fired],
        "decisions": decisions,
        "failures": failures,
    }


def main() -> int:
    configure_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=2000, help="random inputs per pack")
    parser.add_argument("--seed", type=int, default=20261117)
    args = parser.parse_args()

    total_rules = total_fired = total_failures = total_runs = 0
    print(f"seed {args.seed}, {args.iterations} random inputs per pack\n")
    print("| pack | random inputs | violations | rules fired | deny | manual_review | condition_allow | allow |")
    print("|---|---|---|---|---|---|---|---|")
    for pack_id in list_supported_pack_ids():
        report = run_fuzz(pack_id, args.iterations, args.seed)
        total_runs += report["iterations"]
        total_rules += report["rule_count"]
        total_fired += len(report["fired_rule_ids"])
        total_failures += len(report["failures"])
        print(
            f"| {pack_id} | {report['iterations']} | {len(report['failures'])} | "
            f"{len(report['fired_rule_ids'])}/{report['rule_count']} | "
            + " | ".join(str(report["decisions"][d]) for d in DEFAULT_DECISION_ORDER)
            + " |"
        )
        for rule_id in report["never_fired"]:
            print(f"<!-- never fired: {pack_id}: {rule_id} -->")
        for answers, violations in report["failures"][:3]:
            print(f"<!-- violation: {pack_id}: {violations} input={answers} -->")

    print(
        f"\nTotal: {total_runs} evaluations, {total_failures} violations, "
        f"{total_fired}/{total_rules} rules fired at least once."
    )
    return 1 if total_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
