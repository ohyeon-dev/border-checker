from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from app.schemas.cloud_connections import CloudEvidenceId


class EvaluateRequest(BaseModel):
    pack_id: str = Field(
        default="gdpr",
        description="Registered policy pack identifier",
    )
    aws_data: Dict[str, Any] = Field(
        ...,
        description="Auto or semi-auto collected cloud input data",
    )
    policy_data: Dict[str, Any] = Field(
        ...,
        description="Manual legal or business context input data",
    )
    schema_file_name: Optional[str] = Field(
        default=None,
        description="Optional schema file override used for validation and merge",
    )
    pack_file_name: Optional[str] = Field(
        default=None,
        description="Optional policy pack file override used for evaluation",
    )
    cloud_evidence_id: Optional[CloudEvidenceId] = Field(
        default=None,
        description=(
            "Id returned by an S3 bucket check. When present, the cloud facts the "
            "server stored for that check are used and cannot be overridden by "
            "aws_data or policy_data."
        ),
    )
