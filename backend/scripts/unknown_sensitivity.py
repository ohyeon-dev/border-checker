"""Find answers the rules ignore ("fail-open" candidates).

Usage (from the backend folder):

    python scripts/unknown_sensitivity.py

Method: take every scenario that currently ends in ``allow``. For each input
that is answered ``true`` (a control that is in place), change only that one
answer to "unknown" (null) and then to ``false``, and evaluate again. If the
result is still ``allow``, that answer has no effect on the outcome: either
the question is not connected to any rule, or an "unknown" answer slips
through. Each hit is something a reviewer should look at; it is not
automatically a bug (for example a cross-border notice does not matter for
in-country processing).
"""

import copy

from _common import configure_output, load_all_scenarios

from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import load_pack
from app.services.request_merge_service import build_merged_input_from_request


def decide(pack_id, aws_data, policy_data) -> str:
    try:
        merged = build_merged_input_from_request(
            pack_id=pack_id, aws_data=aws_data, policy_data=policy_data
        )
    except ValueError:
        return "rejected"
    return evaluate_rules(merged, load_pack(pack_id))["final_decision"]


def analyse():
    """Yield (pack_id, scenario_id, checked, still_allow_unknown, still_allow_false)."""
    for scenario in load_all_scenarios():
        if scenario["expected_decision"] != "allow":
            continue
        pack_id = scenario["pack_id"]
        sources = {"aws_data": scenario["aws_data"], "policy_data": scenario["policy_data"]}
        checked = 0
        still_allow = {None: [], False: []}

        for source_name, values in sources.items():
            for field, value in values.items():
                if value is not True:
                    continue
                checked += 1
                for replacement in (None, False):
                    changed = copy.deepcopy(sources)
                    changed[source_name][field] = replacement
                    if decide(pack_id, changed["aws_data"], changed["policy_data"]) == "allow":
                        still_allow[replacement].append(field)

        yield pack_id, scenario["scenario_id"], checked, still_allow[None], still_allow[False]


def main() -> int:
    configure_output()
    total_checked = total_unknown = total_false = 0

    print("| pack | allow scenario | 'true' answers checked | still allow when unknown | still allow when false |")
    print("|---|---|---|---|---|")
    for pack_id, scenario_id, checked, unknown_hits, false_hits in analyse():
        total_checked += checked
        total_unknown += len(unknown_hits)
        total_false += len(false_hits)
        print(
            f"| {pack_id} | {scenario_id} | {checked} | "
            f"{len(unknown_hits)}: {', '.join(unknown_hits) or '-'} | "
            f"{len(false_hits)}: {', '.join(false_hits) or '-'} |"
        )

    print(
        f"\nTotal: {total_checked} answers checked, "
        f"{total_unknown} still allow when unknown, {total_false} still allow when false."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
