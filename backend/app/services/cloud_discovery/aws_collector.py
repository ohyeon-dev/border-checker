import os
from typing import Any, Dict

from app.services.cloud_discovery.aws_s3_review_service import (
    _policy_requires_secure_transport,
)


def build_mock_aws_s3_discovery(
    bucket_name: str,
    region: str | None = None,
    sample_discovery: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    if sample_discovery is not None:
        return sample_discovery

    return {
        "bucket_name": bucket_name,
        "region": region,
        "encryption": {"default_sse_enabled": None},
        "bucket_policy": {"secure_transport_required": None},
        "public_access_block": {},
        "tags": {},
    }


def collect_aws_s3_bucket_live(
    bucket_name: str,
    region: str | None = None,
) -> Dict[str, Any]:
    try:
        import boto3  # type: ignore[import-not-found]
        from botocore.exceptions import ClientError  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "AWS live discovery requires optional dependencies. Install boto3 "
            "and configure AWS_PROFILE/AWS_REGION or server-side AWS credentials."
        ) from exc

    s3 = boto3.client("s3", region_name=region or os.getenv("AWS_REGION") or None)
    discovered: Dict[str, Any] = {
        "bucket_name": bucket_name,
        "region": None,
        "encryption": {"default_sse_enabled": None},
        "bucket_policy": {"secure_transport_required": None},
        "public_access_block": {},
        "tags": {},
    }

    try:
        location = s3.get_bucket_location(Bucket=bucket_name)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        raise ValueError(f"S3 버킷 위치를 조회할 수 없습니다: {code or 'unknown error'}") from exc
    location_constraint = location.get("LocationConstraint")
    if location_constraint == "EU":
        location_constraint = "eu-west-1"
    discovered["region"] = location_constraint or "us-east-1"

    def _code(exc: ClientError) -> str:
        return str(exc.response.get("Error", {}).get("Code", ""))

    try:
        encryption = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get(
            "Rules", []
        )
        discovered["encryption"]["default_sse_enabled"] = bool(rules)
        discovered["encryption"]["effective"] = True
    except ClientError as exc:
        if _code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
            # Since 2023 S3 always applies SSE-S3 as a baseline.
            discovered["encryption"]["default_sse_enabled"] = False
            discovered["encryption"]["effective"] = True
        # Other errors (e.g. AccessDenied) stay unknown instead of "False".

    try:
        block = s3.get_public_access_block(Bucket=bucket_name)
        discovered["public_access_block"] = block.get("PublicAccessBlockConfiguration", {})
    except ClientError:
        discovered["public_access_block"] = {}

    try:
        tag_response = s3.get_bucket_tagging(Bucket=bucket_name)
        discovered["tags"] = {
            item["Key"]: item["Value"] for item in tag_response.get("TagSet", [])
        }
    except ClientError:
        discovered["tags"] = {}

    try:
        policy = s3.get_bucket_policy(Bucket=bucket_name)
        discovered["bucket_policy"]["secure_transport_required"] = (
            _policy_requires_secure_transport(policy.get("Policy"))
        )
    except ClientError as exc:
        discovered["bucket_policy"]["secure_transport_required"] = (
            False if _code(exc) == "NoSuchBucketPolicy" else None
        )

    return discovered
