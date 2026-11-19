from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.cloud_connections import CloudEvidenceId


class ReportEvaluationItem(BaseModel):
    pack_id: str = Field(..., description="Registered policy pack identifier")
    aws_data: Dict[str, Any]
    policy_data: Dict[str, Any]


class ReportRequest(BaseModel):
    title: str = Field(default="", max_length=120)
    evaluations: List[ReportEvaluationItem] = Field(..., min_length=1, max_length=5)
    cloud_evidence_id: Optional[CloudEvidenceId] = Field(
        default=None,
        description="Id returned by an S3 bucket check; applied to every evaluation in the report.",
    )
