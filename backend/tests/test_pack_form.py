"""Generated questions for packs without a hand-written screen.

``GET /api/v1/packs/{pack_id}/form`` turns a pack's input schema into a list
of questions. The UI draws them for any pack it has no hand-written screen
for. These tests check the mapping and, most importantly, that answering only
the generated questions is enough to run an evaluation for every pack,
including the JSON-only example pack.
"""

import unittest

from auth_support import authed_client

from app.services.merge_service import flatten_input_fields
from app.services.pack_loader import list_supported_pack_ids, load_input_schema

from test_pack_extensibility import PACK_ID, ExamplePackTestCase


def answers_from_form(form, current_region, target_region, value_for_boolean=None):
    """Build an evaluation request the way the UI does from generated questions.

    Unanswered yes/no questions stay "잘 모르겠음" (null) when allowed, select
    questions take their first option, text questions get a sample value.
    """
    aws, policy = {}, {}
    for field in form["fields"]:
        kind, key = field["kind"], field["key"]
        if kind == "segmented":
            value = value_for_boolean if field["nullable"] else bool(value_for_boolean)
        elif kind == "select":
            value = None if field["nullable"] else field["options"][0]["value"]
        elif kind == "region":
            value = current_region if key == "current_region" else target_region
        else:
            value = "sample"
        (aws if field["source"] == "aws" else policy)[key] = value
    return aws, policy


class FormMappingTests(unittest.TestCase):
    def setUp(self):
        self.client = authed_client()

    def test_every_input_field_becomes_exactly_one_question(self):
        for pack_id in list_supported_pack_ids():
            with self.subTest(pack_id=pack_id):
                form = self.client.get(f"/api/v1/packs/{pack_id}/form").json()
                keys = [field["key"] for field in form["fields"]]
                self.assertEqual(len(keys), len(set(keys)))
                self.assertEqual(set(keys), set(flatten_input_fields(load_input_schema(pack_id))))

    def test_schema_types_map_to_question_kinds(self):
        schema = load_input_schema("korea_pipa")
        form = self.client.get("/api/v1/packs/korea_pipa/form").json()
        fields = {field["key"]: field for field in form["fields"]}
        inputs = flatten_input_fields(schema)

        nullable_bool = fields["encryption_at_rest"]
        self.assertEqual(nullable_bool["kind"], "segmented")
        self.assertEqual([o["value"] for o in nullable_bool["options"]], ["true", "false", "unknown"])
        self.assertEqual(fields["target_region"]["kind"], "region")
        self.assertEqual(fields["dataset_name"]["kind"], "text")
        for key, meta in inputs.items():
            if "enum" in meta:
                with self.subTest(field=key):
                    self.assertEqual(fields[key]["kind"], "select")

    def test_cloud_fields_go_to_aws_data_and_answers_to_policy_data(self):
        form = self.client.get("/api/v1/packs/gdpr/form").json()
        sources = {field["key"]: field["source"] for field in form["fields"]}
        self.assertEqual(sources["encryption_at_rest"], "aws")
        self.assertEqual(sources["lawful_basis"], "policy")

    def test_labels_are_korean_where_known(self):
        form = self.client.get("/api/v1/packs/gdpr/form").json()
        labels = {field["key"]: field["label"] for field in form["fields"]}
        self.assertEqual(labels["encryption_at_rest"], "저장 시 암호화")

    def test_summary_lists_the_regions_of_each_pack(self):
        summaries = {item["pack_id"]: item for item in self.client.get("/api/v1/packs").json()}
        self.assertEqual(summaries["korea_pipa"]["regions"], ["ap-northeast-2"])
        self.assertIn("eu-central-1", summaries["gdpr"]["regions"])
        self.assertNotIn("eu-west-2", summaries["gdpr"]["regions"])  # London is not EU/EEA

    def test_unknown_pack_is_404(self):
        self.assertEqual(self.client.get("/api/v1/packs/nope/form").status_code, 404)


class GeneratedFormDrivesEvaluationTests(ExamplePackTestCase):
    """Uses the temporary pack folder with the JSON-only sixth pack."""

    def test_example_pack_form_uses_its_own_labels_regions_and_aliases(self):
        form = authed_client().get(f"/api/v1/packs/{PACK_ID}/form").json()
        labels = {field["key"]: field["label"] for field in form["fields"]}
        self.assertEqual(labels["contains_special_data"], "PDPX 특수 정보 포함 여부")
        self.assertEqual(form["regions"], ["ap-southeast-1"])
        self.assertEqual(form["cloud_fact_aliases"], {"contains_sensitive_data": "contains_special_data"})

    def test_generated_answers_are_enough_to_evaluate_every_pack(self):
        client = authed_client()
        for pack_id in list_supported_pack_ids():
            form = client.get(f"/api/v1/packs/{pack_id}/form").json()
            home = form["regions"][0] if form["regions"] else "ap-northeast-2"
            for value in (None, True, False):
                with self.subTest(pack_id=pack_id, answers=value):
                    aws, policy = answers_from_form(form, home, "us-east-1", value)
                    response = client.post(
                        "/api/v1/evaluate",
                        json={"pack_id": pack_id, "aws_data": aws, "policy_data": policy},
                    )
                    self.assertEqual(response.status_code, 200, response.text)

    def test_all_unknown_answers_never_give_allow(self):
        client = authed_client()
        for pack_id in list_supported_pack_ids():
            form = client.get(f"/api/v1/packs/{pack_id}/form").json()
            home = form["regions"][0] if form["regions"] else "ap-northeast-2"
            aws, policy = answers_from_form(form, home, "us-east-1", None)
            with self.subTest(pack_id=pack_id):
                result = client.post(
                    "/api/v1/evaluate", json={"pack_id": pack_id, "aws_data": aws, "policy_data": policy}
                ).json()
                self.assertNotEqual(result["final_decision"], "allow")


if __name__ == "__main__":
    unittest.main()
