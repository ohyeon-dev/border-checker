from typing import Any, Dict, List

from app.services.derivation import REFERENCE_SETS, evaluate_expression
from app.services.pack_validation import CHECKLIST_DECISION_FIELD
from app.services.resolution_service import (
    collect_required_evidence,
    collect_reviewer_notes,
)


def dedupe_items(values: List[str]) -> List[str]:
    seen = set()
    result: List[str] = []

    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)

    return result


def build_ambiguity_summary(
    final_decision: str,
    evidence_gaps: List[str],
) -> str:
    if final_decision == "manual_review":
        return "입력 사실관계 또는 법적 해석에 공백이 있어 자동 판정만으로는 결론을 확정하지 않았습니다."

    if evidence_gaps:
        return "핵심 문서 또는 증빙이 일부 비어 있어 실행 전 확인이 필요합니다."

    if final_decision == "deny":
        return "차단 사유가 명확해 보완 전까지 진행 근거가 부족합니다."

    if final_decision == "condition_allow":
        return "이전 자체를 배제하지는 않지만 보완 조치 완료가 전제됩니다."

    return "현재 입력 범위에서는 추가 해석 공백이 크지 않습니다."


def build_auto_reviewer_checklist(
    pack_data: Dict[str, Any],
    merged_input: Dict[str, Any],
    final_decision: str,
) -> List[str]:
    """Checklist lines from the pack's ``reviewer_checklist``.

    Each entry is ``{"when": <expression>, "text": "..."}``; the expression
    sees the merged input plus ``final_decision``.
    """
    context = {**merged_input, CHECKLIST_DECISION_FIELD: final_decision}
    return [
        item["text"]
        for item in pack_data.get("reviewer_checklist", [])
        if evaluate_expression(item["when"], context, REFERENCE_SETS) is True
    ]


def build_qualitative_review_hints(
    pack_data: Dict[str, Any],
    triggered_rules: List[Dict[str, Any]],
    final_decision: str,
    merged_input: Dict[str, Any],
) -> Dict[str, Any]:
    evidence_gaps = collect_required_evidence(triggered_rules)
    reviewer_checklist = dedupe_items(
        collect_reviewer_notes(triggered_rules)
        + build_auto_reviewer_checklist(pack_data, merged_input, final_decision)
        + pack_data.get("review_guidance", [])
    )

    return {
        "manual_review_recommended": final_decision == "manual_review"
        or len(evidence_gaps) > 0,
        "ambiguity_summary": build_ambiguity_summary(final_decision, evidence_gaps),
        "evidence_gaps": evidence_gaps,
        "reviewer_checklist": reviewer_checklist,
    }
