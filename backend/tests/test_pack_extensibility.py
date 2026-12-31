"""A sixth jurisdiction can be added with JSON files only.

``tests/fixtures/example_pack`` is a made-up pack ("PDPX"): a manifest, an
input schema with its own derived fields, value set and cloud alias, and a
pack file with rules, transfer wording, reviewer checklist and field labels.
The tests copy the five real packs plus this folder into a temporary policy
pack folder, point the server at it with ``BORDER_CHECKER_POLICY_PACKS_DIR``
and use the new pack through the same code paths as the real ones, without
any Python change.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auth_support import authed_client

from app.services import cloud_evidence, pack_loader
from app.services.evaluation_pipeline import run_evaluation
from app.services.file_loader import clear_file_cache
from app.services.pack_loader import (
    clear_pack_registry_cache,
    list_supported_pack_ids,
    load_input_schema,
    load_pack,
)
from app.services.pack_validation import find_satisfying_context, lint_pack
from app.services.report_service import render_report_html
from app.utils.path_helper import POLICY_PACKS_DIR_ENV, get_backend_root

BACKEND = get_backend_root()
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "example_pack"
PACK_ID = "example_pdpx"

SECURE = {"encryption_at_rest": True, "encryption_in_transit": True, "access_control_in_place": True}


def answers(target_region, **policy):
    aws = {"current_region": "ap-southeast-1", **SECURE}
    base = {"dataset_name": "members", "target_region": target_region, "contains_special_data": False}
    base.update(policy)
    return aws, base


class ExamplePackTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="bc-packs-"))
        self.root = self.tmp / "policy_packs"
        shutil.copytree(BACKEND / "policy_packs", self.root)
        shutil.copytree(FIXTURE, self.root / "example_pack")
        self.env = mock.patch.dict("os.environ", {POLICY_PACKS_DIR_ENV: str(self.root)})
        self.env.start()
        # Re-scan on every lookup so edits made by a test are seen at once.
        self.recheck = mock.patch.object(pack_loader, "REGISTRY_RECHECK_SECONDS", 0)
        self.recheck.start()
        clear_pack_registry_cache()
        clear_file_cache()

    def tearDown(self):
        self.recheck.stop()
        self.env.stop()
        clear_pack_registry_cache()
        clear_file_cache()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def evaluate(self, target_region, **policy):
        aws, data = answers(target_region, **policy)
        return run_evaluation(PACK_ID, aws, data)


class NewPackIsUsableTests(ExamplePackTestCase):
    def test_new_pack_is_discovered_after_the_existing_ones(self):
        self.assertEqual(
            list_supported_pack_ids(),
            ["gdpr", "saudi_pdpl", "lgpd", "taiwan", "korea_pipa", PACK_ID],
        )

    def test_new_pack_passes_the_same_lint_as_the_real_packs(self):
        pack, schema = load_pack(PACK_ID), load_input_schema(PACK_ID)
        self.assertEqual(lint_pack(pack, schema), [])
        for rule in pack["rules"]:
            with self.subTest(rule=rule["rule_id"]):
                self.assertIsNotNone(find_satisfying_context(rule["when"]))

    def test_every_declared_scenario_gives_its_decision(self):
        inputs = {
            "pdpx-domestic-secure": answers("ap-southeast-1"),
            "pdpx-us-no-basis": answers("us-east-1"),
            "pdpx-jp-contract-weak-security": (
                {"current_region": "ap-southeast-1", "encryption_at_rest": True,
                 "encryption_in_transit": False, "access_control_in_place": True},
                answers("ap-northeast-1", transfer_contract_in_place=True)[1],
            ),
            "pdpx-unknown-region": answers("not-a-region"),
        }
        for scenario in load_pack(PACK_ID)["sample_scenarios"]:
            with self.subTest(scenario=scenario["scenario_id"]):
                aws, data = inputs[scenario["scenario_id"]]
                result = run_evaluation(PACK_ID, aws, data)
                self.assertEqual(result["final_decision"], scenario["expected_decision"])

    def test_derived_fields_come_from_the_schema(self):
        merged = self.evaluate("ap-northeast-1", transfer_contract_in_place=True)["merged_input"]
        self.assertEqual(merged["target_country"], "JP")
        self.assertIs(merged["transfer_outside_pdpx"], True)
        self.assertIs(merged["recipient_country_approved"], True)  # value set in the schema
        self.assertIs(merged["pdpx_transfer_basis_available"], True)

        # A contract with a country not on the list is not a basis.
        merged = self.evaluate("us-east-1", transfer_contract_in_place=True)["merged_input"]
        self.assertIs(merged["recipient_country_approved"], False)
        self.assertIs(merged["pdpx_transfer_basis_available"], False)

    def test_unknown_answer_is_not_treated_as_yes(self):
        result = self.evaluate("ap-northeast-1", transfer_contract_in_place=True, contains_special_data=None)
        self.assertEqual(result["final_decision"], "manual_review")
        result = self.evaluate("us-east-1", transfer_consent_obtained=None)
        self.assertEqual(result["final_decision"], "deny")

    def test_wording_checklist_and_labels_come_from_the_pack(self):
        result = self.evaluate("us-east-1")
        self.assertIn("가상 법제 PDPX 기준 역외 이전으로 평가됩니다.", result["explanation"])
        self.assertIn("가상 법제 PDPX 기준 역외 이전 여부: 예", result["evaluation_trace"]["input_observations"])
        checklist = result["qualitative_review_hints"]["reviewer_checklist"]
        self.assertIn("PDPX 역외 이전 동의 또는 승인국 계약을 확인하세요.", checklist)
        self.assertIn("PDPX 담당자 검토를 거치세요.", checklist)
        # The old code gave any unknown pack the GDPR checklist.
        self.assertFalse(any("DPA" in line or "DPIA" in line for line in checklist))
        facts = " ".join(result["triggered_rules"][0]["matched_facts"])
        self.assertIn("PDPX 역외 이전 여부", facts)

        html = render_report_html([result], title="pdpx")
        self.assertIn("PDPX 이전 근거", html)

    def test_cloud_facts_reach_the_pack_specific_field(self):
        record = cloud_evidence.store_evidence(
            "aws", "bucket", {"contains_sensitive_data": True, **SECURE}, "test", owner="tester"
        )
        aws, data = answers("ap-southeast-1")
        result = run_evaluation(PACK_ID, aws, data, cloud_evidence_id=record["evidence_id"], owner="tester")
        self.assertIs(result["merged_input"]["contains_special_data"], True)
        self.assertIn("contains_special_data", result["cloud_evidence"]["overridden_fields"])
        self.assertIn("PDPX 특수 정보 처리 근거를 확인하세요.", result["qualitative_review_hints"]["reviewer_checklist"])

    def test_http_api_lists_and_evaluates_the_new_pack(self):
        client = authed_client()
        listed = {item["pack_id"] for item in client.get("/api/v1/packs").json()}
        self.assertIn(PACK_ID, listed)

        aws, data = answers("ap-southeast-1")
        response = client.post(
            "/api/v1/evaluate", json={"pack_id": PACK_ID, "aws_data": aws, "policy_data": data}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["final_decision"], "allow")

        response = client.post(
            "/api/v1/evaluate",
            json={"pack_id": PACK_ID, "aws_data": aws, "policy_data": {**data, "transfer_consent_obtained": "yes"}},
        )
        self.assertEqual(response.status_code, 400)  # schema types are enforced for the new pack too

    def test_no_python_file_mentions_the_new_pack(self):
        for path in (BACKEND / "app").rglob("*.py"):
            with self.subTest(path=path.name):
                self.assertNotIn(PACK_ID, path.read_text(encoding="utf-8"))
                self.assertNotIn("pdpx", path.read_text(encoding="utf-8").lower())


class BrokenPackIsRejectedTests(ExamplePackTestCase):
    def edit(self, file_name, change):
        path = self.root / "example_pack" / file_name
        data = json.loads(path.read_text(encoding="utf-8"))
        change(data)
        path.write_text(json.dumps(data), encoding="utf-8")
        clear_file_cache()

    def test_unknown_derivation_operator_is_rejected_when_loading(self):
        self.edit("input_schema_v1.json", lambda d: d["derivations"][0].update(expr={"lookup": "x"}))
        with self.assertRaises(ValueError):
            load_input_schema(PACK_ID)

    def test_unknown_value_set_is_rejected_when_loading(self):
        self.edit("input_schema_v1.json", lambda d: d.pop("value_sets"))
        with self.assertRaises(ValueError):
            load_input_schema(PACK_ID)

    def test_missing_derivations_list_is_rejected(self):
        """Without it every derived field would be silently absent."""
        self.edit("input_schema_v1.json", lambda d: d.pop("derivations"))
        with self.assertRaises(ValueError):
            load_input_schema(PACK_ID)

    def test_broken_checklist_expression_is_rejected_when_loading(self):
        self.edit("example_pack_v1.json", lambda d: d["reviewer_checklist"][0].update(when={"field": "x", "eq": True}))
        with self.assertRaises(ValueError):
            load_pack(PACK_ID)

    def test_misspelt_field_is_reported_by_lint(self):
        def misspell(data):
            data["derivations"][2]["expr"]["if"][2]["neq"][0] = {"field": "target_contry"}
        self.edit("input_schema_v1.json", misspell)
        problems = lint_pack(load_pack(PACK_ID), load_input_schema(PACK_ID))
        self.assertTrue(any("target_contry" in problem for problem in problems), problems)

    def test_manifest_and_pack_file_must_agree_on_the_id(self):
        self.edit("example_pack_v1.json", lambda d: d.update(pack_id="gdpr"))
        with self.assertRaises(ValueError):
            load_pack(PACK_ID)

    def test_malformed_manifests_are_rejected(self):
        cases = {
            "upper-case id": {"pack_id": "Example"},
            "path in id": {"pack_id": "../gdpr"},
            "no schema file": {"schema_file": ""},
            "order not a number": {"display_order": "first"},
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.edit("manifest.json", lambda d, c=change: d.update(c))
                clear_pack_registry_cache()
                with self.assertRaises(ValueError):
                    list_supported_pack_ids()
                shutil.copy(FIXTURE / "manifest.json", self.root / "example_pack" / "manifest.json")
                clear_file_cache()

    def test_malformed_wording_blocks_are_rejected(self):
        cases = {
            "wording not an object": lambda d: d.update(transfer_wording="x"),
            "wording without noun": lambda d: d["transfer_wording"].pop("noun"),
            "when_false not a list": lambda d: d["transfer_wording"].update(when_false={}),
            "checklist item not an object": lambda d: d["reviewer_checklist"].append("x"),
            "checklist without text": lambda d: d["reviewer_checklist"][0].pop("text"),
            "labels not text": lambda d: d.update(field_labels={"a": 1}),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                shutil.copy(FIXTURE / "example_pack_v1.json", self.root / "example_pack" / "example_pack_v1.json")
                self.edit("example_pack_v1.json", change)
                with self.assertRaises(ValueError):
                    load_pack(PACK_ID)

    def test_bad_cloud_alias_map_is_rejected(self):
        self.edit("input_schema_v1.json", lambda d: d.update(cloud_fact_aliases={"a": 1}))
        with self.assertRaises(ValueError):
            load_input_schema(PACK_ID)

    def test_lint_reports_missing_wording_and_unknown_fields(self):
        def change(data):
            data.pop("transfer_wording")
            data.pop("reviewer_checklist")
        self.edit("example_pack_v1.json", change)
        problems = lint_pack(load_pack(PACK_ID), load_input_schema(PACK_ID))
        self.assertTrue(any("transfer_wording is missing" in p for p in problems))
        self.assertTrue(any("reviewer_checklist is missing" in p for p in problems))

        shutil.copy(FIXTURE / "example_pack_v1.json", self.root / "example_pack" / "example_pack_v1.json")
        def unknown(data):
            data["transfer_wording"]["flag"] = "no_such_flag"
            data["transfer_wording"]["when_false"] = [{"when": {"is_true": {"field": "ghost"}}, "text": "t"}]
            data["reviewer_checklist"][0]["when"] = {"is_true": {"field": "ghost"}}
        self.edit("example_pack_v1.json", unknown)
        problems = lint_pack(load_pack(PACK_ID), load_input_schema(PACK_ID))
        self.assertEqual(sum("ghost" in p or "no_such_flag" in p for p in problems), 3, problems)

    def test_lint_reports_derivation_gaps(self):
        def change(data):
            data["derivations"] = [d for d in data["derivations"] if d["field"] != "recipient_country_approved"]
            data["derivations"].append({"field": "undeclared_result", "expr": {"const": True}})
        self.edit("input_schema_v1.json", change)
        problems = lint_pack(load_pack(PACK_ID), load_input_schema(PACK_ID))
        self.assertTrue(any("'recipient_country_approved' is declared but no derivation" in p for p in problems))
        self.assertTrue(any("'undeclared_result': field is not declared" in p for p in problems))

    def test_edited_manifest_takes_effect_without_restart(self):
        self.assertEqual(load_pack(PACK_ID)["version"], "1.0.0")
        folder = self.root / "example_pack"
        pack = json.loads((folder / "example_pack_v1.json").read_text(encoding="utf-8"))
        pack["version"] = "1.1.0"
        (folder / "example_pack_v2.json").write_text(json.dumps(pack), encoding="utf-8")
        self.edit("manifest.json", lambda d: d.update(pack_file="example_pack_v2.json"))
        self.assertEqual(load_pack(PACK_ID)["version"], "1.1.0")

    def test_removed_pack_folder_is_reported_as_unknown(self):
        self.assertIn(PACK_ID, list_supported_pack_ids())
        shutil.rmtree(self.root / "example_pack")
        clear_pack_registry_cache()
        with self.assertRaises(FileNotFoundError):
            load_pack(PACK_ID)

    def test_missing_policy_pack_folder_is_a_clear_error(self):
        with mock.patch.dict("os.environ", {POLICY_PACKS_DIR_ENV: str(self.tmp / "nowhere")}):
            with self.assertRaises(FileNotFoundError):
                list_supported_pack_ids()

    def test_two_folders_cannot_claim_the_same_pack_id(self):
        shutil.copytree(self.root / "example_pack", self.root / "example_pack_copy")
        clear_pack_registry_cache()
        with self.assertRaises(ValueError):
            list_supported_pack_ids()


class RegistryTests(unittest.TestCase):
    def test_registry_scan_is_reused_between_lookups(self):
        clear_pack_registry_cache()
        first = pack_loader.get_pack_registry()
        self.assertIs(pack_loader.get_pack_registry(), first)
        with mock.patch.object(pack_loader, "REGISTRY_RECHECK_SECONDS", 0):
            self.assertIsNot(pack_loader.get_pack_registry(), first)

    def test_default_folder_has_exactly_the_five_real_packs(self):
        self.assertEqual(
            list_supported_pack_ids(), ["gdpr", "saudi_pdpl", "lgpd", "taiwan", "korea_pipa"]
        )


if __name__ == "__main__":
    unittest.main()
