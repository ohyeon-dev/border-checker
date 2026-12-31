from typing import Any, Dict, List, Mapping, Optional

from app.core.constants import FIELD_LABELS_KO


def humanize_field_name(field: str, labels: Optional[Mapping[str, str]] = None) -> str:
    return (labels if labels is not None else FIELD_LABELS_KO).get(
        field, field.replace("_", " ")
    )


def format_value(value: Any) -> str:
    if value is True:
        return "예"
    if value is False:
        return "아니오"
    if value is None:
        return "미확인"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value)
    return str(value)


def build_leaf_result(
    *,
    field: str,
    actual: Any,
    matched: bool,
    expectation: str,
    labels: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    statement = (
        f"{humanize_field_name(field, labels)}이(가) {expectation} 조건을 "
        f"{'충족' if matched else '충족하지 않음'}"
        f" (현재 값: {format_value(actual)})"
    )
    return {
        "matched": matched,
        "facts": [statement] if matched else [],
        "unmet_facts": [] if matched else [statement],
    }


def evaluate_condition_with_trace(
    condition: Dict[str, Any],
    context: Dict[str, Any],
    labels: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Evaluate a rule's ``when`` condition and explain why it (did not) match.

    ``labels`` maps field names to the Korean names used in the explanation
    (the shared ``FIELD_LABELS_KO`` plus the pack's own ``field_labels``).
    """
    if not condition:
        return {
            "matched": True,
            "facts": ["추가 조건이 없어 기본적으로 적용됩니다."],
            "unmet_facts": [],
        }

    if "all" in condition:
        sub_results = [evaluate_condition_with_trace(sub, context, labels) for sub in condition["all"]]
        matched = all(result["matched"] for result in sub_results)
        facts: List[str] = []
        unmet_facts: List[str] = []

        for result in sub_results:
            facts.extend(result["facts"])
            unmet_facts.extend(result["unmet_facts"])

        return {
            "matched": matched,
            "facts": facts if matched else [],
            "unmet_facts": unmet_facts if not matched else [],
        }

    if "any" in condition:
        sub_results = [evaluate_condition_with_trace(sub, context, labels) for sub in condition["any"]]
        matched_results = [result for result in sub_results if result["matched"]]
        matched = len(matched_results) > 0

        if matched:
            facts: List[str] = []
            for result in matched_results:
                facts.extend(result["facts"])
            return {
                "matched": True,
                "facts": facts,
                "unmet_facts": [],
            }

        unmet_facts: List[str] = []
        for result in sub_results:
            unmet_facts.extend(result["unmet_facts"])
        return {
            "matched": False,
            "facts": [],
            "unmet_facts": unmet_facts,
        }

    if "not" in condition:
        sub_result = evaluate_condition_with_trace(condition["not"], context, labels)
        matched = not sub_result["matched"]
        statement = "하위 조건이 충족되지 않아 부정 조건이 적용됩니다."

        return {
            "matched": matched,
            "facts": [statement] if matched else [],
            "unmet_facts": [] if matched else [statement],
        }

    field = condition.get("field")
    actual = context.get(field)

    if "eq" in condition:
        expected = condition["eq"]
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=actual == expected,
            expectation=f"{format_value(expected)}",
        )

    if "neq" in condition:
        expected = condition["neq"]
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=actual != expected,
            expectation=f"{format_value(expected)}가 아님",
        )

    if "in" in condition:
        allowed_values = condition["in"]
        allowed_text = ", ".join(format_value(item) for item in allowed_values)
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=actual in allowed_values,
            expectation=f"[{allowed_text}] 중 하나",
        )

    if condition.get("not_null") is True:
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=actual is not None,
            expectation="값이 존재함",
        )

    if condition.get("is_null") is True:
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=actual is None,
            expectation="값이 비어 있음",
        )

    if condition.get("truthy") is True:
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=bool(actual) is True,
            expectation="참 상태",
        )

    if condition.get("falsy") is True:
        return build_leaf_result(
            labels=labels,
            field=field,
            actual=actual,
            matched=bool(actual) is False,
            expectation="거짓 상태",
        )

    raise ValueError(f"Unsupported condition format: {condition}")


def evaluate_condition(condition: Dict[str, Any], context: Dict[str, Any]) -> bool:
    return evaluate_condition_with_trace(condition, context)["matched"]
