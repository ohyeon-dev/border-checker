"""Scenario regression tests for all five packs.

Each pack lists sample scenarios (name + expected decision) in its metadata.
``sample_inputs/demo_scenarios.json`` (GDPR) and
``sample_inputs/pack_scenarios.json`` (other packs) hold the actual inputs, so
the expected decisions are checked by running the real pipeline.
"""

import json
import unittest

from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import list_supported_pack_ids, load_pack
from app.services.request_merge_service import build_merged_input_from_request
from app.utils.path_helper import get_sample_input_path

# Scenarios where the pack metadata and the rules disagree. Keep this empty:
# if a pack's declared expected decision stops matching what the rules
# produce, either the rule or the scenario description has to be fixed.
KNOWN_DECLARED_MISMATCHES = {}


def load_scenarios():
    sample_path = get_sample_input_path()
    scenarios = []
    demo = json.loads((sample_path / "demo_scenarios.json").read_text(encoding="utf-8"))
    for scenario in demo["scenarios"]:
        scenarios.append({"pack_id": "gdpr", "declared_in_pack": True, **scenario})
    packs = json.loads((sample_path / "pack_scenarios.json").read_text(encoding="utf-8"))
    scenarios.extend(packs["scenarios"])
    return scenarios


def run_scenario(scenario):
    merged = build_merged_input_from_request(
        pack_id=scenario["pack_id"],
        aws_data=scenario["aws_data"],
        policy_data=scenario["policy_data"],
    )
    return evaluate_rules(merged, load_pack(scenario["pack_id"]))


class PackScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = load_scenarios()

    def test_scenario_ids_are_unique(self):
        keys = [(s["pack_id"], s["scenario_id"]) for s in self.scenarios]
        self.assertEqual(len(keys), len(set(keys)))

    def test_every_scenario_produces_the_expected_decision(self):
        for scenario in self.scenarios:
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                result = run_scenario(scenario)
                self.assertEqual(result["final_decision"], scenario["expected_decision"])

    def test_every_scenario_triggers_its_key_rules(self):
        """The decision must be right for the intended reason."""
        for scenario in self.scenarios:
            expected_rule_ids = scenario.get("expected_rule_ids", [])
            if not expected_rule_ids:
                continue
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                triggered = {rule["rule_id"] for rule in run_scenario(scenario)["triggered_rules"]}
                self.assertTrue(set(expected_rule_ids) <= triggered, triggered)

    def test_every_scenario_declared_in_a_pack_has_executable_inputs(self):
        available = {(s["pack_id"], s["scenario_id"]) for s in self.scenarios}
        for pack_id in list_supported_pack_ids():
            for declared in load_pack(pack_id)["sample_scenarios"]:
                with self.subTest(pack=pack_id, scenario=declared["scenario_id"]):
                    self.assertIn((pack_id, declared["scenario_id"]), available)

    def test_declared_decisions_match_except_known_mismatches(self):
        actual_by_key = {
            (s["pack_id"], s["scenario_id"]): s["expected_decision"] for s in self.scenarios
        }
        mismatches = {}
        for pack_id in list_supported_pack_ids():
            for declared in load_pack(pack_id)["sample_scenarios"]:
                key = (pack_id, declared["scenario_id"])
                if actual_by_key[key] != declared["expected_decision"]:
                    mismatches[key] = (declared["expected_decision"], actual_by_key[key])
        self.assertEqual(mismatches, KNOWN_DECLARED_MISMATCHES)

    def test_every_pack_has_scenarios_for_all_four_decisions(self):
        seen = {}
        for scenario in self.scenarios:
            seen.setdefault(scenario["pack_id"], set()).add(scenario["expected_decision"])
        for pack_id in list_supported_pack_ids():
            with self.subTest(pack=pack_id):
                self.assertEqual(
                    seen.get(pack_id), {"deny", "manual_review", "condition_allow", "allow"}
                )


if __name__ == "__main__":
    unittest.main()
