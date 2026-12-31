"""Question list for packs that have no hand-written screen.

The five original packs have questions written by hand in
``frontend/app/guided-pack-config.ts``. A pack added with JSON only has none,
so the UI asks for this description instead and draws generic questions from
it. Everything comes from the pack's input schema; nothing here knows about a
particular jurisdiction.

How a schema field becomes a question:

====================================  ========================================
schema type                           question
====================================  ========================================
contains ``boolean``                  ``segmented``: 예 / 아니오, plus
                                      "잘 모르겠음" when ``null`` is allowed
has an ``enum`` list                  ``select`` over the listed values
string whose name ends in ``_region`` ``region``: pick an AWS region
any other string                      ``text``: free input
====================================  ========================================

Labels use the pack's ``field_labels``, then the shared Korean names, then the
field name itself. The schema ``description`` becomes the help text. Fields in
``collected_fields`` go to ``aws_data`` in the evaluation request, the rest to
``policy_data``; derived fields are never asked.
"""

from typing import Any, Dict, List

from app.services.evaluation_service import field_labels_for
from app.services.pack_loader import get_pack_location, load_input_schema, load_pack

YES_NO = [{"value": "true", "label": "예"}, {"value": "false", "label": "아니오"}]
UNKNOWN = {"value": "unknown", "label": "잘 모르겠음"}


def _types(meta: Dict[str, Any]) -> List[str]:
    declared = meta.get("type")
    types = declared if isinstance(declared, list) else [declared]
    return [item for item in types if isinstance(item, str)]


def _humanize(name: str) -> str:
    return name.replace("_", " ")


def build_field(key: str, meta: Dict[str, Any], source: str, labels: Dict[str, str]) -> Dict[str, Any]:
    types = _types(meta)
    nullable = "null" in types
    options: List[Dict[str, str]] = []

    if "boolean" in types:
        kind = "segmented"
        options = YES_NO + ([UNKNOWN] if nullable else [])
    elif isinstance(meta.get("enum"), list):
        kind = "select"
        options = [
            {"value": str(value), "label": _humanize(str(value))}
            for value in meta["enum"]
            if value is not None
        ]
    elif key.endswith("_region"):
        kind = "region"
    else:
        kind = "text"

    return {
        "key": key,
        "label": labels.get(key) or _humanize(key),
        "helper": str(meta.get("description") or ""),
        "kind": kind,
        "options": options,
        "required": meta.get("required") is True,
        "nullable": nullable,
        "source": source,
    }


def build_pack_form(pack_id: str) -> Dict[str, Any]:
    pack = load_pack(pack_id)
    schema = load_input_schema(pack_id)
    labels = field_labels_for(pack)
    groups = schema.get("groups", {})
    collected = groups.get("collected_fields", {})

    fields: List[Dict[str, Any]] = []
    for source, group in (
        ("aws", collected.get("auto", {})),
        ("aws", collected.get("semi_auto", {})),
        ("policy", groups.get("manual_context_fields", {})),
    ):
        for key, meta in group.items():
            fields.append(build_field(key, meta if isinstance(meta, dict) else {}, source, labels))

    return {
        "pack_id": pack["pack_id"],
        "pack_name": pack["pack_name"],
        "jurisdiction": pack["jurisdiction"],
        "description": pack["description"],
        **get_pack_location(pack_id),
        "cloud_fact_aliases": dict(schema.get("cloud_fact_aliases", {})),
        "fields": fields,
    }
