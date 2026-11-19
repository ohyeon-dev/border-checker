"""Safety properties of the evaluation engine.

The tool must fail closed: when a fact is unknown or the inputs are odd, the
result may be stricter than necessary but must never be an unearned "allow".
"""

import copy
import sys
import unittest
from pathlib import Path

from app.services.evaluation_service import evaluate_rules
from app.services.merge_service import flatten_input_fields, merge_inputs
from app.services.pack_loader import list_supported_pack_ids, load_input_schema, load_pack
from app.services.request_merge_service import build_merged_input_from_request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from fuzz_evaluate import run_fuzz  # noqa: E402

from test_pack_scenarios import load_scenarios, run_scenario  # noqa: E402

PROCESSOR_FIELD = {
    "gdpr": "uses_processor",
    "saudi_pdpl": "uses_processor",
    "lgpd": "uses_processor",
    "korea_pipa": "uses_processor",
    "taiwan": "uses_commissioned_processor",
}


def allow_scenarios():
    return [s for s in load_scenarios() if s["expected_decision"] == "allow"]


def with_changes(scenario, aws_changes=None, policy_changes=None):
    changed = copy.deepcopy(scenario)
    changed["aws_data"].update(aws_changes or {})
    changed["policy_data"].update(policy_changes or {})
    return changed


class UnknownInputTests(unittest.TestCase):
    def test_all_unknown_answers_never_allow(self):
        """Answering 'unknown' to everything must not pass."""
        for pack_id in list_supported_pack_ids():
            schema = load_input_schema(pack_id)
            answers = {}
            for field, meta in flatten_input_fields(schema).items():
                declared = meta.get("type")
                allowed = declared if isinstance(declared, list) else [declared]
                if "null" in allowed or "boolean" in allowed:
                    answers[field] = None
                else:
                    answers[field] = "unknown"
            for target_region in ("us-east-1", "not-a-real-region"):
                answers.update(current_region="ap-northeast-2", target_region=target_region)
                with self.subTest(pack_id=pack_id, target_region=target_region):
                    merged = merge_inputs(schema, {}, dict(answers))
                    result = evaluate_rules(merged, load_pack(pack_id))
                    self.assertIn(result["final_decision"], {"deny", "manual_review"})

    def test_unknown_processor_usage_is_never_allowed(self):
        """'Do you use an external processor?' = unknown used to skip every
        processor rule and could still end in allow."""
        for scenario in allow_scenarios():
            field = PROCESSOR_FIELD[scenario["pack_id"]]
            changed = with_changes(scenario, aws_changes={field: None})
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                self.assertEqual(run_scenario(changed)["final_decision"], "manual_review")

    def test_unknown_processor_agreement_is_never_allowed(self):
        cases = {
            "gdpr": "dpa_in_place",
            "saudi_pdpl": "processor_agreement_in_place",
            "lgpd": "processor_agreement_in_place",
            "korea_pipa": "dpa_in_place",
        }
        for scenario in allow_scenarios():
            field = cases.get(scenario["pack_id"])
            if field is None:
                continue
            changed = with_changes(scenario, policy_changes={field: None})
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                self.assertEqual(run_scenario(changed)["final_decision"], "manual_review")

    def test_unknown_target_region_is_never_allowed(self):
        for scenario in allow_scenarios():
            changed = with_changes(scenario, policy_changes={"target_region": "not-a-real-region"})
            with self.subTest(pack=scenario["pack_id"], scenario=scenario["scenario_id"]):
                self.assertNotEqual(run_scenario(changed)["final_decision"], "allow")


class CloudFactTests(unittest.TestCase):
    def test_missing_storage_security_is_never_plain_allow(self):
        """Encryption / HTTPS / public-access facts from the cloud must matter
        in every pack (the Taiwan pack used to ignore them)."""
        security_fields = ("encryption_at_rest", "encryption_in_transit", "access_control_in_place")
        for scenario in allow_scenarios():
            for field in security_fields:
                for value in (False, None):
                    changed = with_changes(scenario, aws_changes={field: value})
                    with self.subTest(
                        pack=scenario["pack_id"], scenario=scenario["scenario_id"], field=field, value=value
                    ):
                        self.assertNotEqual(run_scenario(changed)["final_decision"], "allow")


class TaiwanCrossBorderTests(unittest.TestCase):
    def _taiwan_allow(self):
        return next(s for s in allow_scenarios() if s["pack_id"] == "taiwan")

    def test_declared_no_transfer_cannot_hide_a_foreign_target_region(self):
        changed = with_changes(
            self._taiwan_allow(),
            policy_changes={"target_region": "us-east-1", "cross_border_transfer": False},
        )
        merged = build_merged_input_from_request(
            pack_id="taiwan", aws_data=changed["aws_data"], policy_data=changed["policy_data"]
        )
        self.assertTrue(merged["transfer_outside_taiwan"])
        self.assertTrue(merged["cross_border_transfer"])
        result = evaluate_rules(merged, load_pack("taiwan"))
        self.assertNotEqual(result["final_decision"], "allow")

    def test_declared_transfer_is_kept_for_in_country_region(self):
        changed = with_changes(self._taiwan_allow(), policy_changes={"cross_border_transfer": True})
        merged = build_merged_input_from_request(
            pack_id="taiwan", aws_data=changed["aws_data"], policy_data=changed["policy_data"]
        )
        self.assertTrue(merged["cross_border_transfer"])

    def test_new_taipei_aws_region_is_recognised(self):
        changed = with_changes(self._taiwan_allow(), policy_changes={"target_region": "ap-east-2"})
        merged = build_merged_input_from_request(
            pack_id="taiwan", aws_data=changed["aws_data"], policy_data=changed["policy_data"]
        )
        self.assertEqual(merged["target_country"], "TW")
        self.assertFalse(merged["transfer_outside_taiwan"])


class InputTypeValidationTests(unittest.TestCase):
    def _gdpr_allow(self):
        return next(s for s in allow_scenarios() if s["pack_id"] == "gdpr")

    def test_string_instead_of_boolean_is_rejected(self):
        changed = with_changes(self._gdpr_allow(), aws_changes={"encryption_at_rest": "true"})
        with self.assertRaises(ValueError) as caught:
            run_scenario(changed)
        self.assertIn("encryption_at_rest", str(caught.exception))

    def test_number_instead_of_string_is_rejected(self):
        changed = with_changes(self._gdpr_allow(), policy_changes={"lawful_basis": 1})
        with self.assertRaises(ValueError):
            run_scenario(changed)

    def test_undeclared_extra_fields_are_ignored(self):
        changed = with_changes(
            self._gdpr_allow(),
            aws_changes={"kms_encryption_configured": True, "encryption_source": "aws_s3_baseline_sse_s3"},
        )
        self.assertEqual(run_scenario(changed)["final_decision"], "allow")

    def test_caller_cannot_override_derived_fields(self):
        """Derived facts are recomputed after the merge, so sending
        adequacy_decision_exists=true for a non-adequate country has no effect."""
        scenarios = {s["scenario_id"]: s for s in load_scenarios()}
        changed = with_changes(
            scenarios["no-transfer-mechanism"],
            policy_changes={"adequacy_decision_exists": True, "transfer_safeguards_available": True},
        )
        self.assertEqual(run_scenario(changed)["final_decision"], "deny")


class EngineInvariantTests(unittest.TestCase):
    def test_random_inputs_keep_engine_invariants(self):
        """600 seeded random inputs per pack: no crash, strictest decision
        wins, no result without a triggered rule other than manual_review."""
        fired_total = 0
        rule_total = 0
        for pack_id in list_supported_pack_ids():
            report = run_fuzz(pack_id, iterations=600, seed=20261117)
            with self.subTest(pack_id=pack_id):
                self.assertEqual(report["failures"], [])
            fired_total += len(report["fired_rule_ids"])
            rule_total += report["rule_count"]
        # Nearly every rule must be reachable through the real pipeline.
        self.assertGreaterEqual(fired_total / rule_total, 0.95)

    def test_evaluation_does_not_modify_the_shared_pack(self):
        """Packs are cached and shared between requests."""
        pack = load_pack("gdpr")
        snapshot = copy.deepcopy(pack)
        for scenario in load_scenarios():
            if scenario["pack_id"] == "gdpr":
                run_scenario(scenario)
        self.assertEqual(pack, snapshot)
        self.assertIs(load_pack("gdpr"), pack)


if __name__ == "__main__":
    unittest.main()
