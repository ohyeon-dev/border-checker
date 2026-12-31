"""Frozen copy of the jurisdiction-specific code before it moved into the packs.

Do not edit. Until 2026-11-18 these calculations were Python code
(``app/services/derived_fields.py``, the reviewer checklist in
``qualitative_service.py``, the transfer wording in ``explanation_service.py``
and the field aliases in ``cloud_evidence.py``). They now live in the policy
pack files. ``test_pack_data_equivalence.py`` runs this copy and the data-driven
version side by side on random inputs to show the move changed no result.

When a pack's behaviour is changed on purpose, the equivalence test for that
pack is expected to fail; update this copy in the same change or drop the pack
from the comparison, and say why in the commit.
"""

from typing import Any, Dict, List

from app.core.constants import (
    AWS_REGION_TO_COUNTRY,
    EU_ADEQUACY_COUNTRIES,
    EU_EEA_COUNTRIES,
)


def derive_target_country(target_region: str | None) -> str | None:
    if not target_region:
        return None
    return AWS_REGION_TO_COUNTRY.get(target_region)


def derive_eu_adequacy_decision_exists(
    target_country: str | None,
    merged_data: Dict[str, Any] | None = None,
) -> bool:
    if not target_country:
        return False
    if (
        target_country == "US"
        and merged_data
        and merged_data.get("recipient_us_dpf_certified") is True
    ):
        return True
    return target_country in EU_ADEQUACY_COUNTRIES or target_country in EU_EEA_COUNTRIES


def derive_adequacy_decision_exists(target_country: str | None) -> bool:
    return derive_eu_adequacy_decision_exists(target_country)


def derive_is_third_country_transfer(
    data_subject_region: str | None,
    target_country: str | None,
) -> bool:
    if data_subject_region not in {"EU", "EEA"}:
        return False

    if not target_country:
        return False

    return target_country not in EU_EEA_COUNTRIES


def derive_transfer_safeguards_available(merged_data: Dict[str, Any]) -> bool:
    return any(
        merged_data.get(field) is True
        for field in ("scc_in_place", "bcr_in_place", "other_safeguards_in_place")
    )


def derive_baseline_security_controls_ready(merged_data: Dict[str, Any]) -> bool:
    return all(
        merged_data.get(field) is True
        for field in (
            "encryption_at_rest",
            "encryption_in_transit",
            "access_control_in_place",
        )
    )


def derive_saudi_transfer_outside_kingdom(target_country: str | None) -> bool | None:
    # Unknown destination stays unknown (None) instead of "not a transfer".
    if not target_country:
        return None
    return target_country != "SA"


def derive_saudi_appropriate_safeguards_available(merged_data: Dict[str, Any]) -> bool:
    return any(
        merged_data.get(field) is True
        for field in (
            "binding_common_rules_approved",
            "standard_contractual_clauses_in_place",
            "certification_or_code_in_place",
        )
    )


def derive_saudi_transfer_risk_assessment_required(
    merged_data: Dict[str, Any],
    transfer_outside_kingdom: bool,
    appropriate_safeguards_available: bool,
) -> bool:
    if not transfer_outside_kingdom:
        return False

    if appropriate_safeguards_available:
        return True

    if merged_data.get("transfer_exception_used") is True:
        return True

    return (
        merged_data.get("contains_sensitive_data") is True
        and merged_data.get("large_scale_or_continuous_transfer") is True
    )


def derive_transfer_outside_country(
    target_country: str | None,
    country_code: str,
) -> bool | None:
    if not target_country:
        return None
    return target_country != country_code


def derive_lgpd_appropriate_transfer_mechanism_available(
    merged_data: Dict[str, Any],
) -> bool:
    scc_ready = (
        merged_data.get("standard_contractual_clauses_in_place") is True
        and merged_data.get("standard_contractual_clauses_full_unaltered") is True
    )
    specific_clauses_ready = (
        merged_data.get("specific_contractual_clauses_used") is True
        and merged_data.get("specific_contractual_clauses_anpd_approved") is True
    )
    bcr_ready = (
        merged_data.get("binding_corporate_rules_used") is True
        and merged_data.get("binding_corporate_rules_anpd_approved") is True
    )

    return any(
        (
            scc_ready,
            specific_clauses_ready,
            bcr_ready,
            merged_data.get("certification_or_code_approved") is True,
        )
    )


def derive_pipa_transfer_basis_available(merged_data: Dict[str, Any]) -> bool:
    return any(
        merged_data.get(field) is True
        for field in (
            "separate_consent_for_transfer",
            "treaty_or_statutory_transfer_basis",
            "contract_necessity_disclosed_or_notified",
            "pipa_certified_recipient",
            "pipa_equivalence_recognition_exists",
            # Backward-compatible alias for saved/demo inputs created before the
            # PIPA equivalence concept was split from EU GDPR adequacy.
            "adequacy_decision_exists",
        )
    )


def derive_taiwan_article21_restriction_risk_present(
    merged_data: Dict[str, Any],
) -> bool:
    return any(
        (
            merged_data.get("major_national_interest_involved") is True,
            merged_data.get("treaty_or_agreement_restriction_known") is True,
            merged_data.get("recipient_country_protection_adequate") is False,
            merged_data.get("third_country_circumvention_risk") is True,
            merged_data.get("authority_transfer_restriction_applies") is True,
        )
    )


def build_gdpr_derived_fields(merged_data: Dict[str, Any]) -> Dict[str, Any]:
    target_region = merged_data.get("target_region")
    data_subject_region = merged_data.get("data_subject_region")

    target_country = derive_target_country(target_region)
    adequacy_decision_exists = derive_eu_adequacy_decision_exists(
        target_country,
        merged_data,
    )
    is_third_country_transfer = derive_is_third_country_transfer(
        data_subject_region=data_subject_region,
        target_country=target_country,
    )
    transfer_safeguards_available = derive_transfer_safeguards_available(merged_data)
    baseline_security_controls_ready = derive_baseline_security_controls_ready(
        merged_data
    )

    return {
        "target_country": target_country,
        "target_country_known": target_country is not None,
        "adequacy_decision_exists": adequacy_decision_exists,
        "eu_adequacy_decision_exists": adequacy_decision_exists,
        "adequacy_scope_confirmed": (
            merged_data.get("recipient_us_dpf_certified") is True
            if target_country == "US"
            else adequacy_decision_exists
        ),
        "adequacy_decision_country_only": (
            target_country is not None
            and target_country != "US"
            and adequacy_decision_exists
        ),
        "is_third_country_transfer": is_third_country_transfer,
        "transfer_safeguards_available": transfer_safeguards_available,
        "baseline_security_controls_ready": baseline_security_controls_ready,
    }


def build_taiwan_pdpa_derived_fields(merged_data: Dict[str, Any]) -> Dict[str, Any]:
    target_region = merged_data.get("target_region")
    target_country = derive_target_country(target_region)
    transfer_outside_taiwan = derive_transfer_outside_country(target_country, "TW")
    baseline_security_controls_ready = derive_baseline_security_controls_ready(
        merged_data
    )
    cross_border_transfer = merged_data.get("cross_border_transfer")
    if transfer_outside_taiwan is True:
        # The target region is observably outside Taiwan. A user answer of
        # "no cross-border transfer" must not switch off the Article 21
        # transfer rules, so the region-derived fact wins.
        cross_border_transfer = True
    elif cross_border_transfer is None:
        cross_border_transfer = transfer_outside_taiwan

    return {
        "target_country": target_country,
        "target_country_known": target_country is not None,
        "transfer_outside_taiwan": transfer_outside_taiwan,
        "cross_border_transfer": cross_border_transfer,
        "baseline_security_controls_ready": baseline_security_controls_ready,
        "article21_restriction_risk_present": derive_taiwan_article21_restriction_risk_present(
            merged_data
        ),
    }


def build_lgpd_derived_fields(merged_data: Dict[str, Any]) -> Dict[str, Any]:
    target_region = merged_data.get("target_region")
    target_country = derive_target_country(target_region)
    transfer_outside_brazil = derive_transfer_outside_country(target_country, "BR")
    data_subject_connection = merged_data.get("data_subject_connection")
    lgpd_scope_applies = data_subject_connection in {
        "BRAZIL_RESIDENT",
        "COLLECTED_IN_BRAZIL",
        "OFFER_GOODS_OR_SERVICES_IN_BRAZIL",
        "PROCESSING_IN_BRAZIL",
    }

    return {
        "target_country": target_country,
        "target_country_known": target_country is not None,
        "transfer_outside_brazil": transfer_outside_brazil,
        "lgpd_scope_applies": lgpd_scope_applies,
        "appropriate_transfer_mechanism_available": derive_lgpd_appropriate_transfer_mechanism_available(
            merged_data
        ),
        "baseline_security_controls_ready": derive_baseline_security_controls_ready(
            merged_data
        ),
        "international_transfer_transparency_required": transfer_outside_brazil,
    }


def build_korea_pipa_derived_fields(merged_data: Dict[str, Any]) -> Dict[str, Any]:
    target_region = merged_data.get("target_region")
    target_country = derive_target_country(target_region)
    transfer_outside_korea = derive_transfer_outside_country(target_country, "KR")

    return {
        "target_country": target_country,
        "target_country_known": target_country is not None,
        "transfer_outside_korea": transfer_outside_korea,
        "is_third_country_transfer": transfer_outside_korea,
        "baseline_security_controls_ready": derive_baseline_security_controls_ready(
            merged_data
        ),
        "pipa_transfer_basis_available": derive_pipa_transfer_basis_available(
            merged_data
        ),
    }


def build_saudi_pdpl_derived_fields(merged_data: Dict[str, Any]) -> Dict[str, Any]:
    target_region = merged_data.get("target_region")
    target_country = derive_target_country(target_region)
    transfer_outside_kingdom = derive_saudi_transfer_outside_kingdom(target_country)
    appropriate_safeguards_available = derive_saudi_appropriate_safeguards_available(
        merged_data
    )
    baseline_security_controls_ready = derive_baseline_security_controls_ready(
        merged_data
    )
    transfer_risk_assessment_required = derive_saudi_transfer_risk_assessment_required(
        merged_data=merged_data,
        transfer_outside_kingdom=transfer_outside_kingdom,
        appropriate_safeguards_available=appropriate_safeguards_available,
    )

    return {
        "target_country": target_country,
        "target_country_known": target_country is not None,
        "transfer_outside_kingdom": transfer_outside_kingdom,
        "appropriate_safeguards_available": appropriate_safeguards_available,
        "baseline_security_controls_ready": baseline_security_controls_ready,
        "transfer_risk_assessment_required": transfer_risk_assessment_required,
    }


def _select_pack_builder(schema_id: str):
    if schema_id.startswith("saudi_pdpl"):
        return build_saudi_pdpl_derived_fields
    if schema_id.startswith(("taiwan", "taiwan_pdpa")):
        return build_taiwan_pdpa_derived_fields
    if schema_id.startswith(("lgpd", "brazil_lgpd")):
        return build_lgpd_derived_fields
    if schema_id.startswith("pipa"):
        return build_korea_pipa_derived_fields
    return build_gdpr_derived_fields


def build_derived_fields(
    merged_data: Dict[str, Any],
    schema: Dict[str, Any],
) -> Dict[str, Any]:
    schema_id = str(schema.get("schema_id", "")).lower()
    derived = _select_pack_builder(schema_id)(merged_data)

    # Source location discovered from the cloud (e.g. S3 bucket region) is
    # surfaced as a country so it is visible in the evaluation trace and can
    # be compared with the target country.
    current_country = derive_target_country(merged_data.get("current_region"))
    derived["current_country"] = current_country
    derived["current_country_known"] = current_country is not None
    return derived


# --- qualitative_service.build_auto_reviewer_checklist ---

def build_auto_reviewer_checklist(
    pack_data: Dict[str, Any],
    merged_input: Dict[str, Any],
    final_decision: str,
) -> List[str]:
    pack_id = str(pack_data.get("pack_id", "")).lower()
    checklist: List[str] = []

    if merged_input.get("contains_sensitive_data") is True:
        checklist.append("민감정보 범위와 처리 필요성, 추가 보호조치 문서를 함께 확인하세요.")

    if pack_id == "lgpd":
        if merged_input.get("transfer_outside_brazil") is True:
            checklist.append("ANPD 적정성, 승인 보호조치, 예외 경로와 국제이전 투명성 문서를 함께 확인하세요.")
        if merged_input.get("uses_processor") is True:
            checklist.append("처리자 계약, 준수 검증, 하위처리자 및 후속 이전 통제를 확인하세요.")
        if final_decision in {"deny", "manual_review"}:
            checklist.append("브라질 LGPD 담당자 또는 encarregado 검토를 거쳐 사실관계를 재확인하세요.")
        return checklist

    if pack_id == "korea_pipa":
        if merged_input.get("transfer_outside_korea") is True:
            checklist.append("제28조의8 국외이전 허용 경로, 고지 항목, 보호조치와 재이전 통제를 확인하세요.")
        if merged_input.get("uses_processor") is True:
            checklist.append("위탁문서, 수탁자 공개, 교육·감독과 재위탁 통제 증빙을 확인하세요.")
        if final_decision in {"deny", "manual_review"}:
            checklist.append("개인정보 보호책임자 또는 법무 담당자 검토를 거쳐 보완 경로를 확정하세요.")
        return checklist

    if pack_id == "taiwan":
        if merged_input.get("transfer_outside_taiwan") is True:
            checklist.append("제21조 국외전송 제한 사유와 수령국 보호수준, 주무기관 제한 여부를 확인하세요.")
        if merged_input.get("uses_commissioned_processor") is True:
            checklist.append("위탁 처리 지시, 보안, 목적 제한, 반환·삭제, 감독 조건을 문서로 확인하세요.")
        if final_decision in {"deny", "manual_review"}:
            checklist.append("대만 PDPA 담당자 또는 현지 법무 검토로 제한 사유를 재확인하세요.")
        return checklist

    if pack_id == "saudi_pdpl":
        if merged_input.get("transfer_outside_kingdom") is True:
            checklist.append("대상국 보호수준, 승인된 보호조치, 위험평가 문서를 최신 상태로 확인하세요.")
        if merged_input.get("uses_processor") is True:
            checklist.append("프로세서 계약, 준수 검증, 재이전 구조를 벤더 문서와 함께 확인하세요.")
        if merged_input.get("processing_legal_basis") == "consent":
            checklist.append("동의 철회 처리 방식과 관련 고지 문구가 실제 운영 화면과 일치하는지 확인하세요.")
        if final_decision in {"deny", "manual_review"}:
            checklist.append("자동 결과만으로 종결하지 말고 법무 또는 프라이버시 담당자 검토를 거치세요.")
        return checklist

    if merged_input.get("is_third_country_transfer") is True:
        checklist.append("대상국, 이전 메커니즘, 이전 영향 평가, 보완조치 문서를 함께 확인하세요.")
    if merged_input.get("uses_processor") is True:
        checklist.append("DPA, 수탁자 보증, 하위처리자 및 재이전 통제를 계약서와 함께 확인하세요.")
    if merged_input.get("dpia_required") is True:
        checklist.append("DPIA 결과와 잔여 위험 승인 여부를 프라이버시 담당자와 확인하세요.")
    if final_decision in {"deny", "manual_review"}:
        checklist.append("자동 결과만으로 종결하지 말고 법무·프라이버시·보안 담당자가 함께 사실관계를 재확인하세요.")

    return checklist


# --- explanation_service transfer wording ---

# (merged_input key, jurisdiction label, transfer noun). Order matters: the
# pack-specific keys are checked before the generic GDPR key, because the
# PIPA pack also sets is_third_country_transfer.
TRANSFER_FLAGS = [
    ("transfer_outside_kingdom", "사우디", "국외 이전"),
    ("transfer_outside_brazil", "브라질 LGPD", "국제이전"),
    ("transfer_outside_korea", "한국 PIPA", "국외이전"),
    ("transfer_outside_taiwan", "대만 PDPA", "국외전송"),
    ("is_third_country_transfer", "EU/EEA", "제3국 이전"),
]


def build_transfer_sentence(merged_input: Dict[str, Any]) -> str:
    for key, label, noun in TRANSFER_FLAGS:
        if key not in merged_input:
            continue
        value = merged_input.get(key)
        if value is True:
            return f"{label} 기준 {noun}으로 평가됩니다."
        if value is False:
            if key == "is_third_country_transfer" and merged_input.get(
                "data_subject_region"
            ) not in {"EU", "EEA"}:
                return "EU/EEA 정보주체로 확인되지 않아 GDPR 적용 범위 검토가 필요합니다."
            return f"{label} 기준 {noun}으로 보이지 않습니다."
        return f"대상 위치를 확인할 수 없어 {label} 기준 {noun} 여부를 판단하지 못했습니다."
    return "국외 이전 여부를 판단할 정보가 없습니다."


# --- cloud_evidence aliases ---

PACK_FIELD_ALIASES: Dict[str, Dict[str, str]] = {
    "taiwan": {
        "contains_sensitive_data": "contains_article6_sensitive_data",
        "uses_processor": "uses_commissioned_processor",
    },
}
