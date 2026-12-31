from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.decision import DecisionGrade


class PackSummaryResponse(BaseModel):
    pack_id: str
    pack_name: str
    jurisdiction: str
    version: str
    description: str
    rule_count: int
    supported_decisions: List[DecisionGrade]
    covered_categories: List[str]
    disclaimer: str
    countries: List[str] = Field(default_factory=list)
    regions: List[str] = Field(default_factory=list)


class RuleDetailResponse(BaseModel):
    rule_id: str
    article: str
    title: str
    category: str
    priority: int
    decision: DecisionGrade
    when: Dict[str, Any]
    required_evidence: List[str]
    required_actions: List[str]
    message: str
    references: List[str]
    explanation_template: Optional[str] = None
    reviewer_notes: List[str] = Field(default_factory=list)


class PackDetailResponse(BaseModel):
    pack_id: str
    pack_name: str
    jurisdiction: str
    version: str
    description: str
    supported_decisions: List[DecisionGrade]
    decision_model: Dict[str, Any]
    source_references: List[str]
    assumptions: List[str]
    limitations: List[str]
    disclaimer: str
    rule_count: int
    covered_categories: List[str]
    review_guidance: List[str]
    sample_scenarios: List[Dict[str, Any]]


class PackFormField(BaseModel):
    key: str
    label: str
    helper: str
    kind: Literal["segmented", "select", "region", "text"]
    options: List[Dict[str, str]]
    required: bool
    nullable: bool
    source: Literal["aws", "policy"]


class PackFormResponse(BaseModel):
    """Generated questions for a pack without a hand-written screen."""

    pack_id: str
    pack_name: str
    jurisdiction: str
    description: str
    countries: List[str]
    regions: List[str]
    cloud_fact_aliases: Dict[str, str]
    fields: List[PackFormField]
