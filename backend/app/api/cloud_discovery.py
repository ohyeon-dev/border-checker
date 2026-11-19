from fastapi import APIRouter, HTTPException

from app.core.errors import internal_error, upstream_error
from app.core.settings import ambient_live_discovery_enabled

from app.schemas.cloud_discovery import (
    AwsDiscoveryRequest,
    AzureDiscoveryRequest,
    CloudDiscoveryResponse,
    NormalizeDiscoveryRequest,
)
from app.schemas.cloud_connections import (
    AWSAccessKeyS3ApplyRequest,
    AWSAccessKeyS3CheckRequest,
    AwsS3ApplyRecommendedSettingsRequest,
    AwsS3CheckRequest,
    AwsS3CheckResponse,
)
from app.services.cloud_discovery.aws_collector import (
    build_mock_aws_s3_discovery,
    collect_aws_s3_bucket_live,
)
from app.services.cloud_discovery.azure_collector import (
    build_mock_azure_storage_discovery,
    collect_azure_storage_account_live,
)
from app.services.cloud_discovery.normalizer import normalize_cloud_discovery
from app.services.cloud_discovery.aws_s3_review_service import (
    apply_recommended_s3_settings,
    apply_recommended_s3_settings_with_access_keys,
    check_s3_bucket,
    check_s3_bucket_with_access_keys,
)
from app.services.cloud_connections import get_connection
from app.services.cloud_evidence import store_evidence

router = APIRouter(prefix="/api/v1/cloud-discovery", tags=["cloud-discovery"])


AMBIENT_LIVE_DISABLED_DETAIL = (
    "서버 자격증명을 사용하는 live 조회는 기본적으로 꺼져 있습니다. "
    "IAM Role 연결(/api/v1/cloud-connections) 흐름을 사용하거나, 신뢰할 수 있는 환경에서만 "
    "BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY=true 로 켜 주세요."
)


def _require_ambient_live_discovery() -> None:
    """Block live mode unless the operator opted in.

    Live mode reads the resource with the backend's own cloud credentials.
    Because the API has no login, leaving it open would let any caller read
    the configuration of every bucket or storage account those credentials
    can reach.
    """
    if not ambient_live_discovery_enabled():
        raise HTTPException(status_code=403, detail=AMBIENT_LIVE_DISABLED_DETAIL)


def _with_evidence(result, source: str):
    """Remember what the server just read so a later evaluation can rely on it."""
    record = store_evidence(
        provider="aws",
        resource_id=result["resource_id"],
        normalized_data=result.get("normalized_cloud_data")
        or result.get("normalized_aws_data")
        or {},
        source=source,
    )
    return {
        **result,
        "cloud_evidence_id": record["evidence_id"],
        "cloud_evidence_expires_at": record["expires_at"],
    }


def _connected_aws_connection(connection_id: str):
    record = get_connection(connection_id)
    if record.get("status") != "connected" or not record.get("role_arn"):
        raise ValueError("AWS 연결이 완료되지 않았습니다. Role ARN 등록과 연결 확인을 먼저 진행해 주세요.")
    return record


@router.post("/aws", response_model=CloudDiscoveryResponse)
def discover_aws(payload: AwsDiscoveryRequest):
    try:
        if payload.mode == "live":
            _require_ambient_live_discovery()
            raw_discovery = collect_aws_s3_bucket_live(
                bucket_name=payload.resource_id,
                region=payload.region,
            )
        else:
            raw_discovery = build_mock_aws_s3_discovery(
                bucket_name=payload.resource_id,
                region=payload.region,
                sample_discovery=payload.sample_discovery,
            )

        return normalize_cloud_discovery(
            provider="aws",
            resource_type=payload.resource_type,
            resource_id=payload.resource_id,
            raw_discovery=raw_discovery,
        )
    except HTTPException:
        raise
    except RuntimeError as e:
        raise HTTPException(status_code=501, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, "cloud discovery") from e


@router.post("/aws/s3/check", response_model=AwsS3CheckResponse)
def check_aws_s3_bucket(payload: AwsS3CheckRequest):
    try:
        record = _connected_aws_connection(payload.connection_id)
        return _with_evidence(
            check_s3_bucket(
                role_arn=record["role_arn"],
                external_id=record["external_id"],
                bucket_name=payload.bucket_name,
                region=payload.region,
            ),
            "aws_s3_check_iam_role",
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise upstream_error(
            e,
            "S3 bucket check",
            "S3 버킷 검사 중 오류가 발생했습니다. 입력값과 서버 로그를 확인해 주세요.",
        ) from e


@router.post(
    "/aws/s3/apply-recommended-settings",
    response_model=AwsS3CheckResponse,
)
def apply_aws_s3_recommended_settings(
    payload: AwsS3ApplyRecommendedSettingsRequest,
):
    try:
        record = _connected_aws_connection(payload.connection_id)
        return _with_evidence(
            apply_recommended_s3_settings(
                role_arn=record["role_arn"],
                external_id=record["external_id"],
                bucket_name=payload.bucket_name,
                region=payload.region,
                data_type=payload.data_type,
                contains_sensitive_data=payload.contains_sensitive_data,
                uses_processor=payload.uses_processor,
                apply_encryption=payload.apply_encryption,
                apply_public_access_block=payload.apply_public_access_block,
                apply_secure_transport_policy=payload.apply_secure_transport_policy,
                apply_tags=payload.apply_tags,
            ),
            "aws_s3_check_iam_role",
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise upstream_error(
            e,
            "S3 recommended settings",
            "S3 권장 설정 적용 중 오류가 발생했습니다. 입력값과 서버 로그를 확인해 주세요.",
        ) from e


@router.post("/aws/s3/check-with-keys", response_model=AwsS3CheckResponse)
def check_aws_s3_bucket_with_keys(payload: AWSAccessKeyS3CheckRequest):
    try:
        session_token = (
            payload.session_token.get_secret_value()
            if payload.session_token is not None
            else None
        )
        return _with_evidence(
            check_s3_bucket_with_access_keys(
                access_key_id=payload.access_key_id,
                secret_access_key=payload.secret_access_key.get_secret_value(),
                session_token=session_token,
                region=payload.region,
                bucket_name=payload.bucket_name,
            ),
            "aws_s3_check_access_key",
        )
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise upstream_error(
            e,
            "S3 bucket check with access keys",
            "Access Key 기반 S3 버킷 검사 중 오류가 발생했습니다. 입력값과 S3 권한을 확인해 주세요.",
        ) from e


@router.post("/aws/s3/apply-with-keys", response_model=AwsS3CheckResponse)
def apply_aws_s3_recommended_settings_with_keys(
    payload: AWSAccessKeyS3ApplyRequest,
):
    try:
        session_token = (
            payload.session_token.get_secret_value()
            if payload.session_token is not None
            else None
        )
        return _with_evidence(
            apply_recommended_s3_settings_with_access_keys(
                access_key_id=payload.access_key_id,
                secret_access_key=payload.secret_access_key.get_secret_value(),
                session_token=session_token,
                region=payload.region,
                bucket_name=payload.bucket_name,
                data_type=payload.data_type,
                contains_sensitive_data=payload.contains_sensitive_data,
                uses_processor=payload.uses_processor,
                apply_encryption=payload.apply_encryption,
                apply_public_access_block=payload.apply_public_access_block,
                apply_secure_transport_policy=payload.apply_secure_transport_policy,
                apply_tags=payload.apply_tags,
            ),
            "aws_s3_check_access_key",
        )
    except RuntimeError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise upstream_error(
            e,
            "S3 recommended settings with access keys",
            "Access Key 기반 S3 권장 설정 적용 중 오류가 발생했습니다. 입력값과 S3 쓰기 권한을 확인해 주세요.",
        ) from e


@router.post("/azure", response_model=CloudDiscoveryResponse)
def discover_azure(payload: AzureDiscoveryRequest):
    try:
        if payload.mode == "live":
            _require_ambient_live_discovery()
            raw_discovery = collect_azure_storage_account_live(
                storage_account_name=payload.resource_id,
                subscription_id=payload.subscription_id,
                resource_group=payload.resource_group,
            )
        else:
            raw_discovery = build_mock_azure_storage_discovery(
                storage_account_name=payload.resource_id,
                sample_discovery=payload.sample_discovery,
            )

        return normalize_cloud_discovery(
            provider="azure",
            resource_type=payload.resource_type,
            resource_id=payload.resource_id,
            raw_discovery=raw_discovery,
        )
    except HTTPException:
        raise
    except RuntimeError as e:
        raise HTTPException(status_code=501, detail=str(e)) from e
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, "cloud discovery") from e


@router.post("/normalize", response_model=CloudDiscoveryResponse)
def normalize_discovery(payload: NormalizeDiscoveryRequest):
    try:
        return normalize_cloud_discovery(
            provider=payload.provider,
            resource_type=payload.resource_type,
            resource_id=payload.resource_id,
            raw_discovery=payload.raw_discovery,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise internal_error(e, "cloud discovery normalize") from e
