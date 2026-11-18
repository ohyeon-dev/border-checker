from typing import Any, Dict, List

from app.services.derived_fields import build_derived_fields


def flatten_schema_fields(schema: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    groups = schema.get("groups", {})

    field_map: Dict[str, Dict[str, Any]] = {}

    collected_fields = groups.get("collected_fields", {})
    auto_fields = collected_fields.get("auto", {})
    semi_auto_fields = collected_fields.get("semi_auto", {})
    manual_fields = groups.get("manual_context_fields", {})
    derived_fields = groups.get("derived_fields", {})

    field_map.update(auto_fields)
    field_map.update(semi_auto_fields)
    field_map.update(manual_fields)
    field_map.update(derived_fields)

    return field_map


def is_nullable_field(meta: Dict[str, Any]) -> bool:
    field_type = meta.get("type")

    if isinstance(field_type, list) and "null" in field_type:
        return True

    if isinstance(field_type, str) and "null" in field_type:
        return True

    return False


def validate_required_fields(
    schema: Dict[str, Any],
    merged_data: Dict[str, Any],
) -> List[str]:
    field_map = flatten_schema_fields(schema)
    missing_fields: List[str] = []

    for field_name, meta in field_map.items():
        if meta.get("required") is not True:
            continue

        # 아예 키가 없으면 missing
        if field_name not in merged_data:
            missing_fields.append(field_name)
            continue

        value = merged_data.get(field_name)

        # nullable 필드는 None 허용
        if value is None and not is_nullable_field(meta):
            missing_fields.append(field_name)

    return missing_fields


def _json_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    return "object"


def flatten_input_fields(schema: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Fields a caller may supply (everything except derived fields)."""
    groups = schema.get("groups", {})
    collected_fields = groups.get("collected_fields", {})

    field_map: Dict[str, Dict[str, Any]] = {}
    field_map.update(collected_fields.get("auto", {}))
    field_map.update(collected_fields.get("semi_auto", {}))
    field_map.update(groups.get("manual_context_fields", {}))
    return field_map


def validate_field_types(
    schema: Dict[str, Any],
    input_data: Dict[str, Any],
) -> List[str]:
    """Return fields whose value type does not match the pack input schema.

    The rule engine compares with ``is True`` / ``== False``. A string such as
    "true" would silently be treated as "not confirmed" instead of being
    rejected, so wrong types are refused before evaluation. ``None`` means
    "unknown / not answered" and is left to the required-field check. Fields
    that are not declared in the schema (extra cloud evidence) are ignored.
    """
    problems: List[str] = []

    for field_name, meta in flatten_input_fields(schema).items():
        if field_name not in input_data:
            continue

        value = input_data[field_name]
        if value is None:
            continue

        declared = meta.get("type")
        allowed = declared if isinstance(declared, list) else [declared]
        allowed = [item for item in allowed if isinstance(item, str)]
        if not allowed:
            continue

        actual = _json_type_name(value)
        if actual not in allowed:
            expected = "/".join(item for item in allowed if item != "null")
            problems.append(f"{field_name} (expected {expected}, got {actual})")

    return problems


def merge_inputs(
    schema: Dict[str, Any],
    aws_data: Dict[str, Any],
    policy_data: Dict[str, Any],
) -> Dict[str, Any]:
    merged_data: Dict[str, Any] = {}

    merged_data.update(aws_data)
    merged_data.update(policy_data)

    type_problems = validate_field_types(schema, merged_data)
    if type_problems:
        raise ValueError(
            f"Invalid field types: {', '.join(type_problems)}"
        )

    derived = build_derived_fields(
        merged_data=merged_data,
        schema=schema,
    )
    merged_data.update(derived)

    missing_fields = validate_required_fields(schema, merged_data)
    if missing_fields:
        raise ValueError(
            f"Required fields missing after merge: {', '.join(missing_fields)}"
        )

    return merged_data
