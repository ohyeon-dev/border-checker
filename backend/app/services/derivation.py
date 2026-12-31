"""Derived fields described as data in the input schema.

A pack's input schema lists its derived fields under ``derivations``, in
order. Each entry names a field and an expression that computes it from the
answers and from fields derived earlier in the list::

    "derivations": [
      {"field": "target_country",
       "expr": {"country_of_region": {"field": "target_region"}}},
      {"field": "transfer_outside_korea",
       "expr": {"if": [{"is_null": {"field": "target_country"}},
                       {"const": null},
                       {"neq": [{"field": "target_country"}, {"const": "KR"}]}]}}
    ]

Expressions are JSON objects with exactly one key (the operator):

==================  =====================================================
``field``           value of an answer or an earlier derived field
                    (``null`` when absent)
``const``           a literal value
``is_true``         the value is exactly ``true``
``is_false``        the value is exactly ``false``
``is_null``         the value is ``null`` / absent
``not_null``        the value is not ``null``
``eq`` / ``neq``    ``[a, b]``: equal / not equal (``true`` never equals ``1``)
``in``              ``[value, [literal, ...]]``: value is one of the literals
``in_set``          ``[value, "SET_NAME"]``: value is in a named country set
``all`` / ``any``   list of expressions; each counts only if exactly ``true``
``not``             ``true`` unless the expression is exactly ``true``
``if``              ``[condition, then, else]``; the branch is chosen by
                    whether the condition is exactly ``true``
``country_of_region``  AWS region code to ISO country code, ``null`` if the
                    region is empty or not in the reference table
==================  =====================================================

"Exactly true" matters: an answer of ``null`` ("unknown") is never treated as
a yes, which keeps the engine fail-closed the same way the rule conditions do.

Named sets come from ``value_sets`` in the schema (``{"NAME": ["US", ...]}``)
plus the shared reference sets in ``REFERENCE_SETS``.

Why a separate language from the rule ``when`` conditions: rule conditions
only answer "does this rule fire" (true/false). Derived fields also produce
``null`` and strings (``target_country``), and need ``if`` to express
precedence such as "a region outside Taiwan overrides the user's answer".
"""

from typing import Any, Dict, FrozenSet, List, Mapping, Optional

from app.core.constants import (
    AWS_REGION_TO_COUNTRY,
    EU_ADEQUACY_COUNTRIES,
    EU_EEA_COUNTRIES,
)

# Shared reference data every schema may use by name.
REFERENCE_SETS: Dict[str, FrozenSet[str]] = {
    "EU_EEA_COUNTRIES": frozenset(EU_EEA_COUNTRIES),
    "EU_ADEQUACY_COUNTRIES": frozenset(EU_ADEQUACY_COUNTRIES),
}

UNARY_OPERATORS = ("field", "const", "is_true", "is_false", "is_null", "not_null", "not", "country_of_region")
PAIR_OPERATORS = ("eq", "neq", "in", "in_set")
LIST_OPERATORS = ("all", "any")
OPERATORS = UNARY_OPERATORS + PAIR_OPERATORS + LIST_OPERATORS + ("if",)


def _strict_equal(left: Any, right: Any) -> bool:
    # Python treats True == 1; answers are typed, so a boolean must only ever
    # match a boolean.
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    return left == right


def build_value_sets(schema: Mapping[str, Any]) -> Dict[str, FrozenSet[Any]]:
    sets: Dict[str, FrozenSet[Any]] = dict(REFERENCE_SETS)
    for name, values in (schema.get("value_sets") or {}).items():
        sets[name] = frozenset(values)
    return sets


def evaluate_expression(
    expr: Mapping[str, Any],
    context: Mapping[str, Any],
    value_sets: Mapping[str, FrozenSet[Any]],
) -> Any:
    (operator, argument), = expr.items()

    if operator == "field":
        return context.get(argument)
    if operator == "const":
        return argument

    if operator in ("is_true", "is_false", "is_null", "not_null", "not", "country_of_region"):
        value = evaluate_expression(argument, context, value_sets)
        if operator == "is_true":
            return value is True
        if operator == "is_false":
            return value is False
        if operator == "is_null":
            return value is None
        if operator == "not_null":
            return value is not None
        if operator == "not":
            return value is not True
        # country_of_region
        if not value:
            return None
        return AWS_REGION_TO_COUNTRY.get(value)

    if operator in ("all", "any"):
        # Short-circuits like Python's all()/any(), so later parts are not
        # evaluated once the answer is known.
        values = (evaluate_expression(part, context, value_sets) is True for part in argument)
        return all(values) if operator == "all" else any(values)

    if operator == "if":
        condition, then_expr, else_expr = argument
        chosen = then_expr if evaluate_expression(condition, context, value_sets) is True else else_expr
        return evaluate_expression(chosen, context, value_sets)

    left_expr, right = argument
    left = evaluate_expression(left_expr, context, value_sets)
    if operator == "eq":
        return _strict_equal(left, evaluate_expression(right, context, value_sets))
    if operator == "neq":
        return not _strict_equal(left, evaluate_expression(right, context, value_sets))
    if operator == "in":
        return any(_strict_equal(left, item) for item in right)
    # in_set
    try:
        return left in value_sets[right]
    except TypeError:  # unhashable value (list/dict) is never a member
        return False


def apply_derivations(
    derivations: List[Mapping[str, Any]],
    merged_data: Mapping[str, Any],
    value_sets: Mapping[str, FrozenSet[Any]],
) -> Dict[str, Any]:
    """Compute derived fields in order; each sees the ones before it."""
    context = dict(merged_data)
    derived: Dict[str, Any] = {}
    for derivation in derivations:
        value = evaluate_expression(derivation["expr"], context, value_sets)
        derived[derivation["field"]] = value
        context[derivation["field"]] = value
    return derived


# --- validation -------------------------------------------------------------


def find_expression_problems(
    expr: Any,
    value_set_names: FrozenSet[str],
    path: str,
) -> List[str]:
    if not isinstance(expr, dict) or len(expr) != 1:
        return [f"{path}: expression must be an object with exactly one operator"]

    (operator, argument), = expr.items()
    if operator not in OPERATORS:
        return [f"{path}: unsupported operator '{operator}'"]

    if operator == "field":
        if not isinstance(argument, str) or not argument:
            return [f"{path}.field: must be a field name"]
        return []
    if operator == "const":
        if isinstance(argument, (dict, list)):
            return [f"{path}.const: must be a string, number, boolean or null"]
        return []

    if operator in UNARY_OPERATORS:
        return find_expression_problems(argument, value_set_names, f"{path}.{operator}")

    if operator in LIST_OPERATORS:
        if not isinstance(argument, list) or not argument:
            return [f"{path}.{operator}: must be a non-empty list"]
        problems: List[str] = []
        for index, part in enumerate(argument):
            problems.extend(find_expression_problems(part, value_set_names, f"{path}.{operator}[{index}]"))
        return problems

    if operator == "if":
        if not isinstance(argument, list) or len(argument) != 3:
            return [f"{path}.if: must be [condition, then, else]"]
        problems = []
        for index, part in enumerate(argument):
            problems.extend(find_expression_problems(part, value_set_names, f"{path}.if[{index}]"))
        return problems

    # eq / neq / in / in_set
    if not isinstance(argument, list) or len(argument) != 2:
        return [f"{path}.{operator}: must be a list of two items"]
    problems = find_expression_problems(argument[0], value_set_names, f"{path}.{operator}[0]")
    right = argument[1]
    if operator in ("eq", "neq"):
        problems.extend(find_expression_problems(right, value_set_names, f"{path}.{operator}[1]"))
    elif operator == "in":
        if not isinstance(right, list) or any(isinstance(item, (dict, list)) for item in right):
            problems.append(f"{path}.in[1]: must be a list of literal values")
    elif right not in value_set_names:
        problems.append(f"{path}.in_set[1]: unknown value set {right!r}")
    return problems


def collect_expression_fields(expr: Any) -> List[str]:
    """Every field name an expression reads."""
    if not isinstance(expr, dict) or len(expr) != 1:
        return []
    (operator, argument), = expr.items()
    if operator == "field":
        return [argument] if isinstance(argument, str) else []
    if operator == "const":
        return []
    if operator in UNARY_OPERATORS:
        return collect_expression_fields(argument)
    if operator in LIST_OPERATORS or operator == "if":
        return [field for part in argument for field in collect_expression_fields(part)]
    if operator in PAIR_OPERATORS and isinstance(argument, list) and argument:
        fields = collect_expression_fields(argument[0])
        if operator in ("eq", "neq") and len(argument) > 1:
            fields += collect_expression_fields(argument[1])
        return fields
    return []


def find_derivation_problems(schema: Mapping[str, Any]) -> List[str]:
    """Structural checks run when a schema is loaded."""
    derivations = schema.get("derivations")
    if derivations is None:
        return ["'derivations' is missing (list the derived fields, or use [])"]
    if not isinstance(derivations, list):
        return ["'derivations' must be a list"]

    value_sets = schema.get("value_sets", {})
    if not isinstance(value_sets, dict) or any(
        not isinstance(values, list) for values in value_sets.values()
    ):
        return ["'value_sets' must map names to lists of values"]
    names = frozenset(REFERENCE_SETS) | frozenset(value_sets)

    problems: List[str] = []
    seen: set = set()
    for index, derivation in enumerate(derivations):
        path = f"derivations[{index}]"
        if not isinstance(derivation, dict):
            problems.append(f"{path}: must be an object")
            continue
        field = derivation.get("field")
        if not isinstance(field, str) or not field:
            problems.append(f"{path}: needs a 'field' name")
        elif field in seen:
            problems.append(f"{path}: '{field}' is derived twice")
        else:
            seen.add(field)
        if "expr" not in derivation:
            problems.append(f"{path}: needs an 'expr'")
            continue
        problems.extend(find_expression_problems(derivation["expr"], names, f"{path}.expr"))
    return problems


def derivation_fields(schema: Mapping[str, Any]) -> Optional[List[str]]:
    derivations = schema.get("derivations")
    if not isinstance(derivations, list):
        return None
    return [d.get("field") for d in derivations if isinstance(d, dict)]
