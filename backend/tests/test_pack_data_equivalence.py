"""The move of jurisdiction logic from Python into the packs changed no result.

``legacy_engine.py`` is a frozen copy of the Python code as it was before the
move (2026-11-17). Each test runs it and the current, data-driven code on the
same inputs and requires identical output:

* derived fields on 2,000 schema-typed random inputs per pack (10,000), and on
  1,000 deliberately mistyped inputs per pack fed straight to the derivation
  step (values such as ``1``, ``""`` or a region where a boolean is expected);
* the reviewer checklist for every random input and each of the four decisions;
* the transfer sentence in the explanation and the transfer line in the trace;
* the cloud fact aliases.

Equality is strict about type: ``True`` and ``1`` are different values here,
although Python's ``==`` treats them as equal.
"""

import random
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

import legacy_engine as legacy

from app.services.cloud_evidence import cloud_fact_aliases
from app.services.condition_evaluator import format_value
from app.services.derivation import collect_expression_fields
from app.services.derived_fields import build_derived_fields
from app.services.explanation_service import build_transfer_observation, build_transfer_sentence
from app.services.merge_service import flatten_input_fields, merge_inputs
from app.services.pack_loader import load_input_schema, load_pack
from app.services.qualitative_service import build_auto_reviewer_checklist

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from fuzz_evaluate import REGIONS, random_input  # noqa: E402

LEGACY_PACKS = ["gdpr", "saudi_pdpl", "lgpd", "taiwan", "korea_pipa"]
SEED = 20261118
TYPED_PER_PACK = 2000
UNTYPED_PER_PACK = 1000
DECISIONS = ["deny", "manual_review", "condition_allow", "allow"]

# Values a careless API caller could send for any field.
ODD_VALUES: List[Any] = [True, False, None, 0, 1, "", "true", "unknown", "consent", "EU", "EEA", "US", "UK"]


def strictly_equal(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            strictly_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(map(strictly_equal, left, right))
    return left == right


def legacy_observation(merged_input: Dict[str, Any]):
    for key, label, noun in legacy.TRANSFER_FLAGS:
        if key in merged_input:
            return f"{label} 기준 {noun} 여부: {format_value(merged_input.get(key))}"
    return None


def fields_read_by_pack(pack_id: str) -> List[str]:
    schema = load_input_schema(pack_id)
    pack = load_pack(pack_id)
    fields = set(flatten_input_fields(schema))
    for derivation in schema["derivations"]:
        fields.update(collect_expression_fields(derivation["expr"]))
    for item in pack["reviewer_checklist"]:
        fields.update(collect_expression_fields(item["when"]))
    # Every flag the old code looked at, whichever pack it belonged to.
    fields.update(key for key, _label, _noun in legacy.TRANSFER_FLAGS)
    fields.update(("contains_sensitive_data", "uses_processor", "dpia_required"))
    fields.discard("final_decision")
    return sorted(fields)


class DerivedFieldEquivalenceTests(unittest.TestCase):
    def assert_same_derivation(self, pack_id, schema, data):
        old = legacy.build_derived_fields(dict(data), schema)
        new = build_derived_fields(dict(data), schema)
        if not strictly_equal(old, new):
            differing = {
                key: (old.get(key), new.get(key))
                for key in old.keys() | new.keys()
                if not strictly_equal(old.get(key), new.get(key))
            }
            self.fail(f"{pack_id}: derived fields differ {differing} for input {data}")

    def test_schema_typed_random_inputs(self):
        for pack_id in LEGACY_PACKS:
            schema = load_input_schema(pack_id)
            rng = random.Random(f"{SEED}:{pack_id}:typed")
            with self.subTest(pack_id=pack_id):
                for _ in range(TYPED_PER_PACK):
                    self.assert_same_derivation(pack_id, schema, random_input(schema, rng))

    def test_mistyped_inputs_straight_to_the_derivation_step(self):
        """No type validation in front: the two versions must still agree."""
        for pack_id in LEGACY_PACKS:
            schema = load_input_schema(pack_id)
            fields = fields_read_by_pack(pack_id)
            rng = random.Random(f"{SEED}:{pack_id}:untyped")
            with self.subTest(pack_id=pack_id):
                for _ in range(UNTYPED_PER_PACK):
                    data = {}
                    for field in fields:
                        roll = rng.random()
                        if roll < 0.15:
                            continue  # field absent
                        if field.endswith("_region"):
                            data[field] = rng.choice(REGIONS + ["", None, 1])
                        else:
                            data[field] = rng.choice(ODD_VALUES)
                    self.assert_same_derivation(pack_id, schema, data)


class WordingEquivalenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.merged_inputs = {}
        for pack_id in LEGACY_PACKS:
            schema = load_input_schema(pack_id)
            rng = random.Random(f"{SEED}:{pack_id}:wording")
            cls.merged_inputs[pack_id] = [
                merge_inputs(schema, {}, random_input(schema, rng))
                for _ in range(TYPED_PER_PACK)
            ]

    def test_reviewer_checklist(self):
        for pack_id in LEGACY_PACKS:
            pack = load_pack(pack_id)
            with self.subTest(pack_id=pack_id):
                for merged in self.merged_inputs[pack_id]:
                    for decision in DECISIONS:
                        self.assertEqual(
                            build_auto_reviewer_checklist(pack, merged, decision),
                            legacy.build_auto_reviewer_checklist(pack, merged, decision),
                        )

    def test_transfer_sentence_and_trace_line(self):
        for pack_id in LEGACY_PACKS:
            wording = load_pack(pack_id)["transfer_wording"]
            with self.subTest(pack_id=pack_id):
                for merged in self.merged_inputs[pack_id]:
                    self.assertEqual(
                        build_transfer_sentence(merged, wording),
                        legacy.build_transfer_sentence(merged),
                    )
                    self.assertEqual(
                        build_transfer_observation(merged, wording),
                        legacy_observation(merged),
                    )

    def test_cloud_fact_aliases(self):
        for pack_id in LEGACY_PACKS:
            with self.subTest(pack_id=pack_id):
                self.assertEqual(
                    cloud_fact_aliases(pack_id), legacy.PACK_FIELD_ALIASES.get(pack_id, {})
                )


if __name__ == "__main__":
    unittest.main()
