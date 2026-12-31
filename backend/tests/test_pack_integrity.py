"""Static consistency checks for every policy pack.

A pack is data. A typo in it does not raise an error by itself, the rule just
never fires. These tests turn such silent mistakes into failures.
"""

import unittest

from app.services.pack_loader import (
    get_pack_registry,
    list_supported_pack_ids,
    load_input_schema,
    load_pack,
    validate_pack_structure,
)
from app.services.pack_validation import (
    collect_condition_fields,
    find_condition_problems,
    find_satisfying_context,
    lint_pack,
)


class PackLintTests(unittest.TestCase):
    def test_every_pack_passes_lint(self):
        for pack_id in list_supported_pack_ids():
            with self.subTest(pack_id=pack_id):
                problems = lint_pack(load_pack(pack_id), load_input_schema(pack_id))
                self.assertEqual(problems, [])

    def test_every_rule_condition_can_be_satisfied(self):
        """A rule whose condition contradicts itself could never fire."""
        for pack_id in list_supported_pack_ids():
            for rule in load_pack(pack_id)["rules"]:
                with self.subTest(pack_id=pack_id, rule_id=rule["rule_id"]):
                    self.assertIsNotNone(find_satisfying_context(rule["when"]))

    def test_every_decision_grade_is_reachable_in_every_pack(self):
        for pack_id in list_supported_pack_ids():
            decisions = {rule["decision"] for rule in load_pack(pack_id)["rules"]}
            with self.subTest(pack_id=pack_id):
                self.assertEqual(
                    decisions, {"deny", "manual_review", "condition_allow", "allow"}
                )

    def test_every_pack_derives_its_own_fields(self):
        """No pack may borrow another pack's derivations (the old code fell back to GDPR)."""
        for pack_id in list_supported_pack_ids():
            schema = load_input_schema(pack_id)
            declared = set(schema["groups"]["derived_fields"])
            derived = {item["field"] for item in schema["derivations"]}
            with self.subTest(pack_id=pack_id):
                self.assertTrue(declared)
                self.assertLessEqual(declared, derived)

    def test_packs_are_listed_in_display_order(self):
        self.assertEqual(
            list_supported_pack_ids(),
            ["gdpr", "saudi_pdpl", "lgpd", "taiwan", "korea_pipa"],
        )

    def test_registry_files_exist_and_pack_ids_match(self):
        for pack_id in get_pack_registry():
            with self.subTest(pack_id=pack_id):
                self.assertEqual(load_pack(pack_id)["pack_id"], pack_id)
                self.assertIn("groups", load_input_schema(pack_id))


class PackValidationHelperTests(unittest.TestCase):
    def test_unsupported_operator_is_reported(self):
        problems = find_condition_problems({"field": "x", "greater_than": 3})
        self.assertTrue(any("unsupported operator" in problem for problem in problems))

    def test_leaf_without_field_is_reported(self):
        self.assertTrue(find_condition_problems({"eq": True}))

    def test_empty_group_is_reported(self):
        self.assertTrue(find_condition_problems({"all": []}))

    def test_nested_fields_are_collected(self):
        condition = {
            "all": [
                {"field": "a", "eq": True},
                {"any": [{"field": "b", "is_null": True}, {"not": {"field": "c", "eq": 1}}]},
            ]
        }
        self.assertEqual(collect_condition_fields(condition), {"a", "b", "c"})

    def test_contradictory_condition_is_unsatisfiable(self):
        condition = {
            "all": [{"field": "a", "eq": True}, {"field": "a", "eq": False}]
        }
        self.assertIsNone(find_satisfying_context(condition))

    def test_lint_reports_field_missing_from_schema(self):
        pack = {
            "decision_model": {
                "precedence": ["deny", "manual_review", "condition_allow", "allow"]
            },
            "rules": [
                {
                    "rule_id": "typo-rule",
                    "article": "test",
                    "title": "Typo",
                    "category": "test",
                    "priority": 10,
                    "decision": "deny",
                    "when": {"field": "encyrption_at_rest", "eq": False},
                    "required_evidence": [],
                    "required_actions": ["fix"],
                    "message": "typo",
                    "references": [],
                }
            ],
        }
        schema = {
            "groups": {
                "collected_fields": {"auto": {"encryption_at_rest": {"type": "boolean"}}},
                "manual_context_fields": {},
                "derived_fields": {},
            }
        }
        problems = lint_pack(pack, schema)
        self.assertTrue(any("encyrption_at_rest" in problem for problem in problems))

    def test_loader_rejects_duplicate_rule_ids(self):
        pack = dict(load_pack("gdpr"))
        pack["rules"] = list(pack["rules"]) + [pack["rules"][0]]
        with self.assertRaises(ValueError):
            validate_pack_structure(pack)

    def test_loader_rejects_malformed_condition(self):
        pack = dict(load_pack("gdpr"))
        broken_rule = dict(pack["rules"][0])
        broken_rule["rule_id"] = "broken-rule"
        broken_rule["when"] = {"field": "lawful_basis", "equals": "consent"}
        pack["rules"] = list(pack["rules"]) + [broken_rule]
        with self.assertRaises(ValueError):
            validate_pack_structure(pack)


if __name__ == "__main__":
    unittest.main()
