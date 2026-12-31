from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import require_user
from app.core.errors import upstream_error
from app.schemas.cloud_connections import (
    AwsConnectionCompleteRequest,
    AwsConnectionCompleteResponse,
    AwsConnectionStartRequest,
    AwsConnectionStartResponse,
)
from app.services.audit_log import audited
from app.services.aws_assume_role_service import test_assume_role
from app.services.cloud_connections import (
    build_quick_create_url,
    create_aws_connection,
    update_connection,
)

router = APIRouter(prefix="/api/v1/cloud-connections", tags=["cloud-connections"])


@router.post("/aws/start", response_model=AwsConnectionStartResponse)
def start_aws_connection(
    payload: AwsConnectionStartRequest,
    username: str = Depends(require_user),
):
    with audited(
        "cloud_connection.start",
        username,
        connection_name=payload.connection_name,
        region=payload.region,
        bucket_name=payload.bucket_name,
        enable_remediation=payload.enable_remediation,
    ) as audit:
        record = create_aws_connection(
            connection_name=payload.connection_name,
            region=payload.region,
            owner=username,
        )
        audit["connection_id"] = record["connection_id"]
    return AwsConnectionStartResponse(
        connection_id=record["connection_id"],
        external_id=record["external_id"],
        cloudformation_url=build_quick_create_url(
            connection_name=payload.connection_name,
            region=payload.region,
            external_id=record["external_id"],
            bucket_name=payload.bucket_name,
            enable_remediation=payload.enable_remediation,
        ),
    )


@router.post("/aws/complete", response_model=AwsConnectionCompleteResponse)
def complete_aws_connection(
    payload: AwsConnectionCompleteRequest,
    username: str = Depends(require_user),
):
    with audited(
        "cloud_connection.complete",
        username,
        connection_id=payload.connection_id,
        role_arn=payload.role_arn,
    ):
        return _complete(payload, username)


def _complete(payload: AwsConnectionCompleteRequest, username: str):
    try:
        record = update_connection(
            payload.connection_id,
            owner=username,
            role_arn=payload.role_arn,
            status="testing",
        )
        caller_identity = test_assume_role(
            role_arn=payload.role_arn,
            external_id=record["external_id"],
        )
        update_connection(
            payload.connection_id,
            owner=username,
            role_arn=payload.role_arn,
            status="connected",
            caller_identity=caller_identity,
        )
        return AwsConnectionCompleteResponse(
            connection_id=payload.connection_id,
            status="connected",
            role_arn=payload.role_arn,
            caller_identity=caller_identity,
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except RuntimeError as e:
        update_connection(payload.connection_id, owner=username, status="failed")
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        # Do not leave the connection stuck in "testing".
        try:
            update_connection(payload.connection_id, owner=username, status="failed")
        except ValueError:
            pass
        raise upstream_error(
            e,
            "AWS connection test",
            "AWS 연결 확인 중 오류가 발생했습니다. Role ARN과 서버 로그를 확인해 주세요.",
        ) from e
