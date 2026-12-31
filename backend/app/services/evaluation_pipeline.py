"""One evaluation request from raw inputs to the final result.

Shared by ``POST /api/v1/evaluate`` and the report endpoint so both run
exactly the same steps.
"""

from typing import Any, Dict, Optional

from app.services.cloud_evidence import apply_evidence, get_evidence
from app.services.evaluation_service import evaluate_rules
from app.services.pack_loader import load_pack
from app.services.request_merge_service import build_merged_input_from_request


def resolve_cloud_evidence(
    pack_id: str,
    aws_data: Dict[str, Any],
    policy_data: Dict[str, Any],
    cloud_evidence_id: Optional[str],
    owner: Optional[str] = None,
):
    """Apply a stored cloud check, if the request refers to one.

    Only checks run by ``owner`` (the logged-in caller) can be used.
    """
    if not cloud_evidence_id:
        return aws_data, policy_data, None
    record = get_evidence(cloud_evidence_id, owner=owner)
    return apply_evidence(pack_id, aws_data, policy_data, record)


def run_evaluation(
    pack_id: str,
    aws_data: Dict[str, Any],
    policy_data: Dict[str, Any],
    schema_file_name: Optional[str] = None,
    pack_file_name: Optional[str] = None,
    cloud_evidence_id: Optional[str] = None,
    owner: Optional[str] = None,
) -> Dict[str, Any]:
    aws_data, policy_data, evidence_summary = resolve_cloud_evidence(
        pack_id, aws_data, policy_data, cloud_evidence_id, owner
    )

    merged_input = build_merged_input_from_request(
        aws_data=aws_data,
        policy_data=policy_data,
        pack_id=pack_id,
        schema_file_name=schema_file_name,
    )
    pack_data = load_pack(pack_id=pack_id, file_name=pack_file_name)
    result = evaluate_rules(merged_input=merged_input, pack_data=pack_data)

    result["cloud_evidence"] = evidence_summary
    if evidence_summary:
        observation = (
            f"클라우드 사실 출처: 서버가 직접 조회한 결과 사용 "
            f"({evidence_summary['provider']} {evidence_summary['resource_id']}, "
            f"{len(evidence_summary['verified_fields'])}개 항목)"
        )
        if evidence_summary["overridden_fields"]:
            observation += (
                " / 요청 값과 달라 서버 값으로 교체: "
                + ", ".join(evidence_summary["overridden_fields"])
            )
    else:
        observation = "클라우드 사실 출처: 요청에 담긴 값 사용 (서버 검증 없음)"
    result["evaluation_trace"]["input_observations"].append(observation)

    return result
