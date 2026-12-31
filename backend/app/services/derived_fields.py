"""Derived fields for an evaluation.

The jurisdiction-specific calculations (is this a transfer out of the
country, is there a transfer basis, ...) used to be one Python function per
pack. They are now written as data in each pack's input schema under
``derivations`` and evaluated by ``app.services.derivation``. Adding a pack
therefore needs no change here.

Only the parts that are the same for every pack stay in code: where the data
currently is (``current_country``), which comes from the cloud check.
"""

from typing import Any, Dict

from app.services.derivation import apply_derivations, build_value_sets, evaluate_expression


def derive_target_country(target_region: str | None) -> str | None:
    return evaluate_expression(
        {"country_of_region": {"field": "region"}}, {"region": target_region}, {}
    )


def build_derived_fields(
    merged_data: Dict[str, Any],
    schema: Dict[str, Any],
) -> Dict[str, Any]:
    derived = apply_derivations(
        schema.get("derivations", []),
        merged_data,
        build_value_sets(schema),
    )

    # Source location discovered from the cloud (e.g. S3 bucket region) is
    # surfaced as a country so it is visible in the evaluation trace and can
    # be compared with the target country.
    current_country = derive_target_country(merged_data.get("current_region"))
    derived["current_country"] = current_country
    derived["current_country_known"] = current_country is not None
    return derived
