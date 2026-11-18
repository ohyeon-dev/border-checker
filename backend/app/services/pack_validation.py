"""Static checks for policy packs.

A policy pack is data, so mistakes in it (a typo in a field name, a duplicated
rule id, a condition that can never be true) do not raise errors by
themselves: the rule simply never fires. These helpers make such mistakes
visible. ``find_condition_problems`` and duplicate-id checks run every time a
pack is loaded; the rest is used by the test suite and ``scripts/pack_report.py``.
"""

from itertools import product
from typing import Any, Dict, Iterator, List, Optional, Set

from app.core.constants import SUPPORTED_DECISIONS
from app.services.condition_evaluator import evaluate_condition

GROUP_OPERATORS = ("all", "any")
VALUE_OPERATORS = ("eq", "neq", "in")
FLAG_OPERATORS = ("not_null", "is_null", "truthy", "falsy")
LEGACY_SCORE_KEYS = ("risk_score_delta", "compliance_score_delta")

_OTHER_STRING = "__some_other_value__"


def iter_condition_leaves(condition: Any) -> Iterator[Dict[str, Any]]:
    """Yield every leaf (single field comparison) of a ``when`` condition."""
    if not isinstance(condition, dict) or not condition:
        return
    for operator in GROUP_OPERATORS:
        if operator in condition:
            for sub_condition in condition[operator]:
                yield from iter_condition_leaves(sub_condition)
            return
    if "not" in condition:
        yield from iter_condition_leaves(condition["not"])
        return
    yield condition


def collect_condition_fields(condition: Any) -> Set[str]:
    return {
        leaf["field"]
        for leaf in iter_condition_leaves(condition)
        if isinstance(leaf.get("field"), str)
    }


def find_condition_problems(condition: Any, path: str = "when") -> List[str]:
    """Describe structural mistakes that would break or silence a rule."""
    if not isinstance(condition, dict):
        return [f"{path}: condition must be an object"]
    if not condition:
        # An empty condition always matches; packs must say so on purpose.
        return [f"{path}: empty condition always matches"]

    for operator in GROUP_OPERATORS:
        if operator in condition:
            sub_conditions = condition[operator]
            if not isinstance(sub_conditions, list) or not sub_conditions:
                return [f"{path}.{operator}: must be a non-empty list"]
            problems: List[str] = []
            for index, sub_condition in enumerate(sub_conditions):
                problems.extend(
                    find_condition_problems(sub_condition, f"{path}.{operator}[{index}]")
                )
            return problems

    if "not" in condition:
        return find_condition_problems(condition["not"], f"{path}.not")

    problems = []
    field = condition.get("field")
    if not isinstance(field, str) or not field:
        problems.append(f"{path}: leaf condition needs a 'field' name")

    operators = [key for key in condition if key != "field"]
    if len(operators) != 1:
        problems.append(
            f"{path}: leaf condition needs exactly one operator, found {operators}"
        )
        return problems

    operator = operators[0]
    if operator in VALUE_OPERATORS:
        if operator == "in" and not isinstance(condition["in"], list):
            problems.append(f"{path}: 'in' needs a list of values")
    elif operator in FLAG_OPERATORS:
        if condition[operator] is not True:
            problems.append(f"{path}: '{operator}' must be true")
    else:
        problems.append(f"{path}: unsupported operator '{operator}'")
    return problems


def find_rule_set_problems(rules: List[Dict[str, Any]]) -> List[str]:
    """Checks cheap enough to run on every pack load."""
    problems: List[str] = []
    seen_ids: Set[str] = set()

    for index, rule in enumerate(rules):
        rule_id = rule.get("rule_id", f"<rule {index}>")
        if rule_id in seen_ids:
            problems.append(f"{rule_id}: duplicate rule_id")
        seen_ids.add(rule_id)
        when_clause = rule.get("when")
        if when_clause == {}:
            # The engine supports "always applies" rules; lint_pack reports
            # them, but loading does not refuse them.
            continue
        for problem in find_condition_problems(when_clause):
            problems.append(f"{rule_id}: {problem}")

    return problems


def declared_schema_fields(schema: Dict[str, Any]) -> Set[str]:
    groups = schema.get("groups", {})
    collected = groups.get("collected_fields", {})
    fields: Set[str] = set()
    for group in (
        collected.get("auto", {}),
        collected.get("semi_auto", {}),
        groups.get("manual_context_fields", {}),
        groups.get("derived_fields", {}),
    ):
        fields.update(group.keys())
    return fields


def lint_pack(pack_data: Dict[str, Any], schema: Dict[str, Any]) -> List[str]:
    """Full consistency check of one pack against its input schema."""
    rules = pack_data.get("rules", [])
    problems = find_rule_set_problems(rules)
    schema_fields = declared_schema_fields(schema)

    precedence = pack_data.get("decision_model", {}).get("precedence", [])
    missing_precedence = sorted(SUPPORTED_DECISIONS - set(precedence))
    if missing_precedence:
        problems.append(f"decision_model.precedence is missing {missing_precedence}")

    for rule in rules:
        rule_id = rule.get("rule_id", "<unknown>")

        if rule.get("when") == {}:
            problems.append(f"{rule_id}: empty condition always matches")

        unknown_fields = sorted(collect_condition_fields(rule.get("when")) - schema_fields)
        if unknown_fields:
            problems.append(f"{rule_id}: fields not declared in input schema {unknown_fields}")

        if rule.get("decision") not in SUPPORTED_DECISIONS:
            problems.append(f"{rule_id}: unsupported decision {rule.get('decision')!r}")

        priority = rule.get("priority")
        if isinstance(priority, bool) or not isinstance(priority, int):
            problems.append(f"{rule_id}: priority must be an integer")

        for text_key in ("article", "title", "message"):
            if not str(rule.get(text_key, "")).strip():
                problems.append(f"{rule_id}: '{text_key}' is empty")

        if rule.get("decision") != "allow" and not rule.get("required_actions"):
            problems.append(f"{rule_id}: non-allow rule has no required_actions")

        for legacy_key in LEGACY_SCORE_KEYS:
            if legacy_key in rule:
                problems.append(f"{rule_id}: leftover score field '{legacy_key}'")

    if "scoring_policy" in pack_data:
        problems.append("leftover 'scoring_policy' block (score-based judgment was removed)")

    for scenario in pack_data.get("sample_scenarios", []):
        if scenario.get("expected_decision") not in SUPPORTED_DECISIONS:
            problems.append(
                f"sample scenario {scenario.get('scenario_id')!r}: invalid expected_decision"
            )

    return problems


def _candidate_values(condition: Dict[str, Any]) -> Dict[str, List[Any]]:
    candidates: Dict[str, List[Any]] = {}
    for leaf in iter_condition_leaves(condition):
        field = leaf.get("field")
        if not isinstance(field, str):
            continue
        values = candidates.setdefault(field, [True, False, None, "", _OTHER_STRING])
        literals = []
        if "eq" in leaf:
            literals.append(leaf["eq"])
        if "neq" in leaf:
            literals.append(leaf["neq"])
        if isinstance(leaf.get("in"), list):
            literals.extend(leaf["in"])
        for literal in literals:
            if not any(literal is value or (type(literal) is type(value) and literal == value) for value in values):
                values.append(literal)
    return candidates


def find_satisfying_context(
    condition: Dict[str, Any],
    max_combinations: int = 200_000,
) -> Optional[Dict[str, Any]]:
    """Return some input that makes ``condition`` true, or None if none exists.

    Used to prove every rule is reachable: a rule whose condition contradicts
    itself (for example the same field required to be both true and false)
    can never fire and would otherwise go unnoticed. The search is a brute
    force over the handful of fields a single rule mentions.
    """
    # A top-level "all" whose parts mention different fields can be solved part
    # by part. This keeps long checklists (ten or more independent conditions)
    # searchable: 5 values x 12 fields would otherwise be 244 million tries.
    if isinstance(condition, dict) and isinstance(condition.get("all"), list):
        groups: List[Dict[str, Any]] = []
        for sub_condition in condition["all"]:
            sub_fields = collect_condition_fields(sub_condition)
            overlapping = [group for group in groups if group["fields"] & sub_fields]
            merged = {"fields": set(sub_fields), "conditions": [sub_condition]}
            for group in overlapping:
                merged["fields"] |= group["fields"]
                merged["conditions"] = group["conditions"] + merged["conditions"]
                groups.remove(group)
            groups.append(merged)

        if len(groups) > 1:
            context: Dict[str, Any] = {}
            for group in groups:
                partial = find_satisfying_context(
                    {"all": group["conditions"]}, max_combinations
                )
                if partial is None:
                    return None
                context.update(partial)
            return context

    candidates = _candidate_values(condition)
    fields = sorted(candidates)

    total = 1
    for field in fields:
        total *= len(candidates[field])
    if total > max_combinations:
        raise ValueError("Condition has too many fields to search exhaustively.")

    for combination in product(*(candidates[field] for field in fields)):
        context = dict(zip(fields, combination))
        if evaluate_condition(condition, context):
            return context
    return None
