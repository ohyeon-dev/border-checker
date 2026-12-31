"""The expression language used for derived fields and pack wording."""

import unittest

from app.services.derivation import (
    REFERENCE_SETS,
    apply_derivations,
    collect_expression_fields,
    evaluate_expression,
    find_derivation_problems,
    find_expression_problems,
)


def ev(expr, **context):
    return evaluate_expression(expr, context, {**REFERENCE_SETS, "S": frozenset({"A", "B"})})


F = lambda name: {"field": name}  # noqa: E731
C = lambda value: {"const": value}  # noqa: E731


class OperatorTests(unittest.TestCase):
    def test_field_and_const(self):
        self.assertEqual(ev(F("x"), x="v"), "v")
        self.assertIsNone(ev(F("missing")))
        self.assertEqual(ev(C(3)), 3)

    def test_unknown_is_never_yes(self):
        for value in (None, 1, "true", "yes"):
            with self.subTest(value=value):
                self.assertFalse(ev({"is_true": F("x")}, x=value))
                self.assertTrue(ev({"not": {"is_true": F("x")}}, x=value))
                self.assertFalse(ev({"all": [{"is_true": F("x")}]}, x=value))

    def test_null_checks_and_is_false(self):
        self.assertTrue(ev({"is_null": F("x")}))
        self.assertTrue(ev({"not_null": F("x")}, x=False))
        self.assertTrue(ev({"is_false": F("x")}, x=False))
        self.assertFalse(ev({"is_false": F("x")}, x=0))

    def test_equality_keeps_booleans_and_numbers_apart(self):
        self.assertFalse(ev({"eq": [F("x"), C(True)]}, x=1))
        self.assertTrue(ev({"neq": [F("x"), C(True)]}, x=1))
        self.assertTrue(ev({"eq": [F("x"), C("US")]}, x="US"))
        self.assertFalse(ev({"in": [F("x"), [True]]}, x=1))

    def test_membership(self):
        self.assertTrue(ev({"in": [F("x"), ["EU", "EEA"]]}, x="EU"))
        self.assertTrue(ev({"in_set": [F("x"), "S"]}, x="A"))
        self.assertTrue(ev({"in_set": [F("x"), "EU_EEA_COUNTRIES"]}, x="DE"))
        self.assertFalse(ev({"in_set": [F("x"), "S"]}, x=["A"]))  # unhashable, not a crash

    def test_if_and_any(self):
        expr = {"if": [{"is_true": F("c")}, C("then"), C("else")]}
        self.assertEqual(ev(expr, c=True), "then")
        self.assertEqual(ev(expr, c=None), "else")
        self.assertTrue(ev({"any": [{"is_true": F("a")}, {"is_true": F("b")}]}, b=True))

    def test_country_of_region(self):
        self.assertEqual(ev({"country_of_region": F("r")}, r="ap-northeast-2"), "KR")
        self.assertIsNone(ev({"country_of_region": F("r")}, r="nowhere-1"))
        self.assertIsNone(ev({"country_of_region": F("r")}, r=""))

    def test_derivations_see_earlier_results(self):
        derived = apply_derivations(
            [
                {"field": "a", "expr": {"is_true": F("x")}},
                {"field": "b", "expr": {"not": {"is_true": F("a")}}},
            ],
            {"x": True},
            REFERENCE_SETS,
        )
        self.assertEqual(derived, {"a": True, "b": False})


class ValidationTests(unittest.TestCase):
    def problems(self, expr):
        return find_expression_problems(expr, frozenset({"S"}), "e")

    def test_valid_expressions_have_no_problems(self):
        for expr in (
            F("x"),
            C(None),
            {"is_true": F("x")},
            {"all": [{"is_true": F("x")}]},
            {"if": [{"is_true": F("x")}, C(1), C(2)]},
            {"eq": [F("x"), C(1)]},
            {"in": [F("x"), ["a", 1]]},
            {"in_set": [F("x"), "S"]},
        ):
            with self.subTest(expr=expr):
                self.assertEqual(self.problems(expr), [])

    def test_malformed_expressions_are_reported(self):
        cases = {
            "not an object": "x",
            "two operators": {"field": "x", "const": 1},
            "unknown operator": {"lookup": "x"},
            "empty field": {"field": ""},
            "object const": {"const": {"a": 1}},
            "empty all": {"all": []},
            "short if": {"if": [C(True), C(1)]},
            "one-sided eq": {"eq": [F("x")]},
            "in without list": {"in": [F("x"), "a"]},
            "in with nested list": {"in": [F("x"), [["a"]]]},
            "unknown set": {"in_set": [F("x"), "NOPE"]},
            "bad nested": {"not": {"lookup": 1}},
        }
        for name, expr in cases.items():
            with self.subTest(case=name):
                self.assertNotEqual(self.problems(expr), [])

    def test_schema_level_checks(self):
        ok = {"derivations": [{"field": "a", "expr": C(True)}]}
        self.assertEqual(find_derivation_problems(ok), [])
        self.assertTrue(find_derivation_problems({}))
        self.assertTrue(find_derivation_problems({"derivations": {}}))
        self.assertTrue(find_derivation_problems({"derivations": ["x"]}))
        self.assertTrue(find_derivation_problems({"derivations": [{"expr": C(1)}]}))
        self.assertTrue(find_derivation_problems({"derivations": [{"field": "a"}]}))
        twice = {"derivations": [{"field": "a", "expr": C(1)}, {"field": "a", "expr": C(2)}]}
        self.assertTrue(any("twice" in p for p in find_derivation_problems(twice)))
        bad_sets = {"derivations": [], "value_sets": {"S": "AB"}}
        self.assertTrue(find_derivation_problems(bad_sets))

    def test_collect_fields(self):
        expr = {"if": [{"eq": [F("a"), F("b")]}, {"in": [F("c"), ["x"]]}, {"in_set": [F("d"), "S"]}]}
        self.assertEqual(sorted(collect_expression_fields(expr)), ["a", "b", "c", "d"])
        self.assertEqual(collect_expression_fields(C(1)), [])
        self.assertEqual(collect_expression_fields("junk"), [])


if __name__ == "__main__":
    unittest.main()
