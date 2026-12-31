"""Printable evaluation report (HTML, saved as PDF from the browser's print dialog).

The report is rendered on the server from a fresh evaluation, not from
results posted by the client, so its content always matches what the engine
actually decides for the given inputs.

Every value placed into the page goes through ``html.escape``: dataset names
and other answers are free text supplied by the user. As a second layer the
page carries a Content-Security-Policy that forbids scripts entirely.
"""

import hashlib
import json
from datetime import datetime, timezone
from html import escape
from typing import Any, Dict, Iterable, List

from app.core.constants import FIELD_LABELS_KO
from app.services.evaluation_service import field_labels_for
from app.services.pack_loader import load_pack

DECISION_LABELS = {
    "deny": "거부 (deny)",
    "manual_review": "담당자 검토 필요 (manual_review)",
    "condition_allow": "조건부 허용 (condition_allow)",
    "allow": "허용 (allow)",
}

DISCLAIMER = (
    "Border Checker는 규칙 기반 의사결정 지원 도구입니다. 이 보고서는 입력된 사실을 "
    "정책 팩의 규칙에 대입한 결과이며 법률 자문이 아닙니다. 실제 운영 반영 전에는 법무, "
    "개인정보보호, 보안 담당자가 사실관계와 문서를 함께 검토해야 합니다."
)

_STYLE = """
* { box-sizing: border-box; }
body { font-family: "Malgun Gothic", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif;
       color: #1c2430; margin: 0; padding: 32px; font-size: 13px; line-height: 1.6; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 28px 0 8px; padding-bottom: 6px; border-bottom: 2px solid #1c2430; }
h3 { font-size: 14px; margin: 18px 0 6px; }
p { margin: 4px 0; }
.meta { color: #5b6675; font-size: 12px; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 4px; font-weight: 700;
         border: 1px solid #1c2430; }
.deny { background: #fde8e8; } .manual_review { background: #fff4d6; }
.condition_allow { background: #e6f0ff; } .allow { background: #e3f6e8; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 12px; }
th, td { border: 1px solid #c9d1dc; padding: 5px 8px; text-align: left; vertical-align: top; }
th { background: #f2f4f7; font-weight: 700; }
ul { margin: 4px 0 10px; padding-left: 20px; }
.pack { page-break-inside: auto; }
.rule { page-break-inside: avoid; }
.note { border: 1px solid #c9d1dc; background: #f8f9fb; padding: 10px 12px; margin-top: 24px; }
.mono { font-family: Consolas, "Courier New", monospace; font-size: 11px; word-break: break-all; }
@media print { body { padding: 0; } h2 { page-break-after: avoid; } }
@page { margin: 16mm; }
"""


def _text(value: Any) -> str:
    """Escaped display text for any answer value."""
    if value is True:
        return "예"
    if value is False:
        return "아니오"
    if value is None or value == "":
        return "미확인"
    if isinstance(value, (list, tuple)):
        return escape(", ".join(str(item) for item in value))
    return escape(str(value))


def _list(items: Iterable[Any], empty: str) -> str:
    rows = [f"<li>{escape(str(item))}</li>" for item in items if str(item).strip()]
    if not rows:
        return f"<p class=\"meta\">{escape(empty)}</p>"
    return "<ul>" + "".join(rows) + "</ul>"


def _badge(decision: str) -> str:
    css_class = decision if decision in DECISION_LABELS else ""
    return f"<span class=\"badge {css_class}\">{escape(DECISION_LABELS.get(decision, decision))}</span>"


def build_fingerprint(results: List[Dict[str, Any]]) -> str:
    """SHA-256 over the inputs and decisions shown in the report.

    Two reports with the same fingerprint were produced from the same inputs,
    pack versions and outcomes. It identifies the content; it is not a
    signature and does not prove who produced the report.
    """
    canonical = [
        {
            "pack_id": result["pack_info"]["pack_id"],
            "pack_version": result["pack_info"]["version"],
            "final_decision": result["final_decision"],
            "triggered_rules": sorted(rule["rule_id"] for rule in result["triggered_rules"]),
            "merged_input": result["merged_input"],
        }
        for result in results
    ]
    encoded = json.dumps(canonical, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _labels_for_result(result: Dict[str, Any]) -> Dict[str, str]:
    """Field names for the pack that produced ``result``."""
    try:
        return field_labels_for(load_pack(result["pack_info"]["pack_id"]))
    except (KeyError, FileNotFoundError, ValueError):
        return FIELD_LABELS_KO


def _render_cloud_evidence(result: Dict[str, Any], field_labels: Dict[str, str]) -> str:
    evidence = result.get("cloud_evidence")
    if not evidence:
        return (
            "<p><strong>클라우드 사실 출처:</strong> 요청에 담긴 값 사용 "
            "(서버가 직접 조회해 검증한 값이 아닙니다)</p>"
        )
    labels = [field_labels.get(field, field) for field in evidence["verified_fields"]]
    html = (
        "<p><strong>클라우드 사실 출처:</strong> 서버가 직접 조회한 결과 "
        f"({escape(str(evidence['provider']))} {escape(str(evidence['resource_id']))}, "
        f"조회 시각 {escape(str(evidence['checked_at']))})</p>"
        f"<p class=\"meta\">서버 조회값으로 고정된 항목: {escape(', '.join(labels))}</p>"
    )
    if evidence["overridden_fields"]:
        overridden = [field_labels.get(field, field) for field in evidence["overridden_fields"]]
        html += (
            "<p class=\"meta\">요청 값이 서버 조회값과 달라 교체된 항목: "
            f"{escape(', '.join(overridden))}</p>"
        )
    return html


def _render_pack(result: Dict[str, Any]) -> str:
    pack = result["pack_info"]
    hints = result["qualitative_review_hints"]
    trace = result["evaluation_trace"]
    field_labels = _labels_for_result(result)

    rule_rows = []
    for rule in result["triggered_rules"]:
        rule_rows.append(
            "<tr class=\"rule\">"
            f"<td>{escape(str(rule['article']))}</td>"
            f"<td>{escape(str(rule['title']))}<br><span class=\"mono\">{escape(str(rule['rule_id']))}</span></td>"
            f"<td>{_badge(rule['decision'])}</td>"
            f"<td>{escape(str(rule['message']))}"
            + (_list(rule["matched_facts"], "") if rule["matched_facts"] else "")
            + "</td></tr>"
        )
    rules_table = (
        "<table><thead><tr><th style=\"width:16%\">근거 조문</th><th style=\"width:26%\">규칙</th>"
        "<th style=\"width:18%\">등급</th><th>사유와 확인된 사실</th></tr></thead><tbody>"
        + "".join(rule_rows)
        + "</tbody></table>"
        if rule_rows
        else "<p class=\"meta\">발동한 규칙이 없습니다. 발동한 규칙이 없으면 결과는 담당자 검토입니다.</p>"
    )

    input_rows = "".join(
        f"<tr><td>{escape(field_labels.get(field, field))}<br>"
        f"<span class=\"mono\">{escape(str(field))}</span></td><td>{_text(value)}</td></tr>"
        for field, value in sorted(result["merged_input"].items())
    )

    return (
        "<section class=\"pack\">"
        f"<h2>{escape(str(pack['pack_name']))} {_badge(result['final_decision'])}</h2>"
        f"<p class=\"meta\">정책 팩 {escape(str(pack['pack_id']))} 버전 {escape(str(pack['version']))} · "
        f"관할 {escape(str(pack['jurisdiction']))} · 규칙 {trace['evaluated_rule_count']}개 평가, "
        f"{trace['matched_rule_count']}개 발동</p>"
        f"<p>{escape(str(result['summary']))}</p>"
        + _render_cloud_evidence(result, field_labels)
        + "<h3>발동한 규칙</h3>"
        + rules_table
        + "<h3>필요 조치</h3>"
        + _list(result["required_actions"], "추가 조치가 없습니다.")
        + "<h3>부족하거나 확인해야 할 증빙</h3>"
        + _list(hints["evidence_gaps"], "추가로 요구된 증빙이 없습니다.")
        + "<h3>검토자 체크리스트</h3>"
        + _list(hints["reviewer_checklist"], "체크리스트 항목이 없습니다.")
        + "<h3>평가에 사용된 입력값</h3>"
        + "<table><thead><tr><th style=\"width:50%\">항목</th><th>값</th></tr></thead><tbody>"
        + input_rows
        + "</tbody></table>"
        + "</section>"
    )


def render_report_html(results: List[Dict[str, Any]], title: str = "") -> str:
    """Build a self-contained HTML document for one or more pack results."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    fingerprint = build_fingerprint(results)
    heading = title.strip() or "국외 이전 컴플라이언스 평가 보고서"

    first_input = results[0]["merged_input"] if results else {}
    flow = (
        f"{_text(first_input.get('current_region'))} ({_text(first_input.get('current_country'))})"
        f" → {_text(first_input.get('target_region'))} ({_text(first_input.get('target_country'))})"
    )

    overview_rows = "".join(
        f"<tr><td>{escape(str(result['pack_info']['pack_name']))}</td>"
        f"<td>{_badge(result['final_decision'])}</td>"
        f"<td>{result['evaluation_trace']['matched_rule_count']} / "
        f"{result['evaluation_trace']['evaluated_rule_count']}</td>"
        f"<td>{'서버 조회' if result.get('cloud_evidence') else '요청 값'}</td></tr>"
        for result in results
    )

    return (
        "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\">"
        "<meta http-equiv=\"Content-Security-Policy\" "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{escape(heading)}</title><style>{_STYLE}</style></head><body>"
        f"<h1>{escape(heading)}</h1>"
        f"<p class=\"meta\">생성 시각 {generated_at} · 데이터셋 {_text(first_input.get('dataset_name'))}</p>"
        f"<p><strong>데이터 이전 흐름:</strong> {flow}</p>"
        "<table><thead><tr><th>법제</th><th>최종 등급</th><th>발동 / 평가 규칙</th>"
        "<th>클라우드 사실 출처</th></tr></thead><tbody>"
        + overview_rows
        + "</tbody></table>"
        + "".join(_render_pack(result) for result in results)
        + f"<div class=\"note\"><p>{escape(DISCLAIMER)}</p>"
        f"<p class=\"meta\">보고서 식별값(SHA-256): <span class=\"mono\">{fingerprint}</span></p></div>"
        "</body></html>"
    )
