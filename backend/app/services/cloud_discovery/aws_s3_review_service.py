import json
import logging
from typing import Any, Dict

from app.services.aws_assume_role_service import (
    build_boto3_client,
    client_error_code as _client_error_code,
)
from app.services.cloud_discovery.normalizer import normalize_cloud_discovery

logger = logging.getLogger("border_checker")

SECURE_TRANSPORT_SID = "BorderCheckerDenyInsecureTransport"


def _aws_s3_error_message(error: Exception, action: str) -> str:
    code = _client_error_code(error)
    message = str(error)
    if code in {"InvalidAccessKeyId", "SignatureDoesNotMatch", "AuthFailure"}:
        return "AWS 키가 올바르지 않습니다. Access Key ID와 Secret Access Key를 확인해 주세요."
    if code in {"ExpiredToken", "InvalidToken", "TokenRefreshRequired"}:
        return "AWS Session Token이 만료되었거나 올바르지 않습니다."
    if code in {"AccessDenied", "AllAccessDisabled", "UnauthorizedOperation"}:
        return f"{action} 권한이 부족합니다. 연결된 IAM 사용자 또는 Role의 S3 권한을 확인해 주세요."
    if code in {"NoSuchBucket", "NotFound"}:
        return "S3 버킷이 존재하지 않습니다. Bucket Name을 확인해 주세요."
    if code in {
        "PermanentRedirect",
        "AuthorizationHeaderMalformed",
        "IllegalLocationConstraintException",
    }:
        return "버킷 region이 입력한 region과 다릅니다. 버킷의 실제 region을 확인해 주세요."
    if "Could not connect" in message or "EndpointConnectionError" in message:
        return "AWS S3에 연결할 수 없습니다. 네트워크와 region 값을 확인해 주세요."
    # Only the AWS error code goes back to the caller; the raw SDK message is
    # kept in the server log.
    logger.warning("AWS S3 call failed during %s: %s", action, message)
    if code:
        return f"{action} 중 AWS 오류가 발생했습니다 (AWS 오류 코드: {code})."
    return f"{action} 중 AWS 오류가 발생했습니다. 서버 로그를 확인해 주세요."


def _read_warning(action: str, error: Exception) -> str:
    code = _client_error_code(error)
    if code in {"AccessDenied", "UnauthorizedOperation"}:
        return f"{action} 읽기 권한이 없어 해당 값은 unknown으로 처리했습니다."
    if code in {
        "NoSuchTagSet",
        "ServerSideEncryptionConfigurationNotFoundError",
        "NoSuchBucketPolicy",
        "NoSuchPublicAccessBlockConfiguration",
    }:
        return f"{action} 설정이 없어서 해당 값은 null/unknown으로 처리했습니다."
    return f"{action} 조회 중 오류가 발생해 해당 값은 unknown으로 처리했습니다."


def _safe_read(
    discovered: Dict[str, Any],
    label: str,
    default: Any,
    func,
    *args,
    **kwargs,
) -> Any:
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        discovered.setdefault("_read_warnings", []).append(
            _read_warning(label, exc)
        )
        return default


def _tag_bool(tags: Dict[str, str], key: str) -> bool | None:
    value = tags.get(key)
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    return None


def _extract_tags(tag_response: Dict[str, Any]) -> Dict[str, str]:
    return {
        item["Key"]: item["Value"]
        for item in tag_response.get("TagSet", [])
        if "Key" in item and "Value" in item
    }


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _principal_is_everyone(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return "*" in _as_list(principal.get("AWS"))
    return False


def _actions_cover_all_s3(action: Any) -> bool:
    return any(item in {"s3:*", "*"} for item in _as_list(action))


def _denies_insecure_transport(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    bool_condition = condition.get("Bool", {})
    if not isinstance(bool_condition, dict):
        return False
    values = _as_list(bool_condition.get("aws:SecureTransport"))
    return any(str(value).lower() == "false" for value in values)


def _policy_requires_secure_transport(policy_text: str | None) -> bool | None:
    """Return True only for a Deny statement that blocks all S3 actions for
    every principal when aws:SecureTransport is false.

    Returns False when a policy exists but has no such statement, and None
    when there is no policy text or it cannot be parsed.
    """
    if not policy_text:
        return None
    try:
        policy = json.loads(policy_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(policy, dict):
        return None
    for statement in _as_list(policy.get("Statement")):
        if not isinstance(statement, dict):
            continue
        if (
            statement.get("Effect") == "Deny"
            and _principal_is_everyone(statement.get("Principal"))
            and _actions_cover_all_s3(statement.get("Action"))
            and _denies_insecure_transport(statement.get("Condition"))
        ):
            return True
    return False


def collect_s3_discovery_with_client(s3, bucket_name: str) -> Dict[str, Any]:
    discovered: Dict[str, Any] = {
        "bucket_name": bucket_name,
        "region": None,
        "encryption": {"default_sse_enabled": None},
        "bucket_policy": {"secure_transport_required": None},
        "public_access_block": {},
        "tags": {},
        "_read_warnings": [],
    }

    try:
        location = s3.get_bucket_location(Bucket=bucket_name)
    except Exception as exc:
        raise RuntimeError(_aws_s3_error_message(exc, "S3 버킷 위치 조회")) from exc
    location_constraint = location.get("LocationConstraint")
    # Legacy buckets report "EU" for eu-west-1 and None/"" for us-east-1.
    if location_constraint == "EU":
        location_constraint = "eu-west-1"
    discovered["region"] = location_constraint or "us-east-1"

    try:
        encryption = s3.get_bucket_encryption(Bucket=bucket_name)
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get(
            "Rules", []
        )
        discovered["encryption"]["default_sse_enabled"] = bool(rules)
        discovered["encryption"]["kms_enabled"] = any(
            rule.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
            in {"aws:kms", "aws:kms:dsse"}
            for rule in rules
        )
        discovered["encryption"]["effective"] = True
        discovered["encryption"]["source"] = (
            "bucket_default_encryption_config"
            if rules
            else "aws_s3_baseline_sse_s3"
        )
    except Exception as exc:
        if _client_error_code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
            discovered["encryption"]["default_sse_enabled"] = False
            discovered["encryption"]["kms_enabled"] = False
            discovered["encryption"]["effective"] = True
            discovered["encryption"]["source"] = "aws_s3_baseline_sse_s3"
        else:
            discovered.setdefault("_read_warnings", []).append(
                _read_warning("S3 암호화 설정", exc)
            )

    public_access = _safe_read(
        discovered,
        "Public Access Block",
        {},
        s3.get_public_access_block,
        Bucket=bucket_name,
    )
    discovered["public_access_block"] = public_access.get(
        "PublicAccessBlockConfiguration",
        {},
    )

    tag_response = _safe_read(
        discovered,
        "S3 태그",
        {},
        s3.get_bucket_tagging,
        Bucket=bucket_name,
    )
    tags = _extract_tags(tag_response)
    discovered["tags"] = tags
    if "data_type" in tags:
        discovered["data_type"] = tags["data_type"]
    if "contains_sensitive_data" in tags:
        discovered["contains_sensitive_data"] = _tag_bool(
            tags,
            "contains_sensitive_data",
        )
    if "uses_processor" in tags:
        discovered["uses_processor"] = _tag_bool(tags, "uses_processor")

    try:
        policy_response = s3.get_bucket_policy(Bucket=bucket_name)
        discovered["bucket_policy"]["secure_transport_required"] = (
            _policy_requires_secure_transport(policy_response.get("Policy"))
        )
    except Exception as exc:
        if _client_error_code(exc) == "NoSuchBucketPolicy":
            # No policy at all means HTTPS is definitely not enforced.
            discovered["bucket_policy"]["secure_transport_required"] = False
        else:
            discovered.setdefault("_read_warnings", []).append(
                _read_warning("Bucket Policy", exc)
            )

    return discovered


def _missing_items(normalized: Dict[str, Any]) -> list[str]:
    missing: list[str] = []
    if normalized.get("encryption_at_rest") is not True:
        missing.append("encryption_at_rest")
    if normalized.get("encryption_in_transit") is not True:
        missing.append("encryption_in_transit")
    if normalized.get("access_control_in_place") is not True:
        missing.append("access_control_in_place")
    if not normalized.get("data_type"):
        missing.append("data_type")
    if normalized.get("contains_sensitive_data") is None:
        missing.append("contains_sensitive_data")
    if normalized.get("uses_processor") is None:
        missing.append("uses_processor")
    return missing


def _null_warnings(normalized: Dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    if normalized.get("contains_sensitive_data") is None:
        warnings.append(
            "contains_sensitive_data는 AWS 기본 속성이 아니므로 S3 태그가 없으면 수동 확인이 필요합니다."
        )
    if normalized.get("uses_processor") is None:
        warnings.append(
            "uses_processor는 AWS 기본 속성이 아니므로 S3 태그가 없으면 수동 확인이 필요합니다."
        )
    if not normalized.get("data_type"):
        warnings.append(
            "data_type은 AWS 기본 속성이 아니므로 S3 태그가 없으면 수동 확인이 필요합니다."
        )
    return warnings


def check_s3_bucket_with_client(
    s3_client,
    bucket_name: str,
    region: str | None = None,
) -> Dict[str, Any]:
    raw = collect_s3_discovery_with_client(s3_client, bucket_name)
    normalized = normalize_cloud_discovery(
        provider="aws",
        resource_type="s3_bucket",
        resource_id=bucket_name,
        raw_discovery=raw,
    )
    normalized_data = normalized.normalized_cloud_data
    warnings = [
        *normalized.warnings,
        *raw.get("_read_warnings", []),
        *_null_warnings(normalized_data),
    ]

    return {
        "provider": "aws",
        "resource_type": "s3_bucket",
        "resource_id": bucket_name,
        "normalized_cloud_data": normalized_data,
        "normalized_aws_data": normalized_data,
        "missing_items": _missing_items(normalized_data),
        "warnings": list(dict.fromkeys(warnings)),
        "evidence": [item.model_dump() for item in normalized.evidence],
        "raw_discovery": raw,
    }


def check_s3_bucket(
    role_arn: str,
    external_id: str,
    bucket_name: str,
    region: str | None = None,
) -> Dict[str, Any]:
    s3 = build_boto3_client("s3", role_arn, external_id, region or "us-east-1")
    return check_s3_bucket_with_client(s3, bucket_name, region)


def _merge_secure_transport_policy(existing_policy: str | None, bucket_name: str) -> str:
    if existing_policy:
        try:
            policy = json.loads(existing_policy)
        except json.JSONDecodeError as exc:
            # Never replace a policy we could not parse: that would silently
            # delete every existing statement.
            raise RuntimeError(
                "기존 Bucket Policy를 해석할 수 없어 HTTPS 강제 정책을 적용하지 않았습니다. "
                "정책을 직접 확인해 주세요."
            ) from exc
        if not isinstance(policy, dict):
            raise RuntimeError(
                "기존 Bucket Policy 형식이 올바르지 않아 HTTPS 강제 정책을 적용하지 않았습니다."
            )
    else:
        policy = {"Version": "2012-10-17", "Statement": []}

    statements = policy.setdefault("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
        policy["Statement"] = statements

    statements[:] = [
        statement
        for statement in statements
        if not isinstance(statement, dict)
        or statement.get("Sid") != SECURE_TRANSPORT_SID
    ]
    statements.append(
        {
            "Sid": SECURE_TRANSPORT_SID,
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [
                f"arn:aws:s3:::{bucket_name}",
                f"arn:aws:s3:::{bucket_name}/*",
            ],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        }
    )
    return json.dumps(policy)


def _read_existing(func, not_found_codes: set[str], action: str, **kwargs) -> Any:
    """Read the current bucket configuration before modifying it.

    Returns None only when AWS reports that the configuration does not exist.
    Any other failure (AccessDenied, throttling, network) aborts the apply step
    instead of treating the configuration as empty and overwriting it.
    """
    try:
        return func(**kwargs)
    except Exception as exc:
        if _client_error_code(exc) in not_found_codes:
            return None
        raise RuntimeError(
            _aws_s3_error_message(exc, f"{action} 기존 설정 조회")
            + " 기존 설정을 덮어쓰지 않도록 적용을 중단했습니다."
        ) from exc


def apply_recommended_s3_settings_with_client(
    s3_client,
    bucket_name: str,
    region: str | None,
    data_type: str | None,
    contains_sensitive_data: bool | None,
    uses_processor: bool | None,
    apply_encryption: bool = True,
    apply_public_access_block: bool = True,
    apply_secure_transport_policy: bool = True,
    apply_tags: bool = True,
) -> Dict[str, Any]:
    applied: list[str] = []
    skipped: list[str] = []

    # 1. Default encryption: only set it when none is configured, so an
    #    existing SSE-KMS / DSSE-KMS configuration is never downgraded.
    if apply_encryption:
        current_encryption = _read_existing(
            s3_client.get_bucket_encryption,
            {"ServerSideEncryptionConfigurationNotFoundError"},
            "S3 암호화",
            Bucket=bucket_name,
        )
        current_rules = (
            (current_encryption or {})
            .get("ServerSideEncryptionConfiguration", {})
            .get("Rules", [])
        )
        if current_rules:
            algorithms = sorted(
                {
                    str(
                        rule.get("ApplyServerSideEncryptionByDefault", {}).get(
                            "SSEAlgorithm"
                        )
                    )
                    for rule in current_rules
                }
            )
            skipped.append(
                f"기본 암호화가 이미 설정되어 있어 기존 설정을 유지했습니다 ({', '.join(algorithms)})."
            )
        else:
            try:
                s3_client.put_bucket_encryption(
                    Bucket=bucket_name,
                    ServerSideEncryptionConfiguration={
                        "Rules": [
                            {
                                "ApplyServerSideEncryptionByDefault": {
                                    "SSEAlgorithm": "AES256",
                                },
                                "BucketKeyEnabled": True,
                            }
                        ]
                    },
                )
            except Exception as exc:
                raise RuntimeError(
                    _aws_s3_error_message(exc, "S3 기본 암호화 적용")
                ) from exc
            applied.append("기본 암호화(AES256)를 설정했습니다.")

    # 2. HTTPS-only policy. Applied before Public Access Block so that an
    #    existing (already public) policy can still be written back merged.
    if apply_secure_transport_policy:
        existing_policy_response = _read_existing(
            s3_client.get_bucket_policy,
            {"NoSuchBucketPolicy"},
            "Bucket Policy",
            Bucket=bucket_name,
        )
        existing_policy = (
            existing_policy_response.get("Policy") if existing_policy_response else None
        )
        if _policy_requires_secure_transport(existing_policy) is True:
            skipped.append("HTTPS 강제 정책이 이미 있어 Bucket Policy를 변경하지 않았습니다.")
        else:
            merged_policy = _merge_secure_transport_policy(existing_policy, bucket_name)
            try:
                s3_client.put_bucket_policy(Bucket=bucket_name, Policy=merged_policy)
            except Exception as exc:
                raise RuntimeError(
                    _aws_s3_error_message(exc, "Bucket Policy 적용")
                ) from exc
            applied.append("기존 정책을 유지한 채 HTTPS 강제 statement를 추가했습니다.")

    # 3. Public Access Block.
    if apply_public_access_block:
        try:
            s3_client.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
        except Exception as exc:
            raise RuntimeError(
                _aws_s3_error_message(exc, "Public Access Block 적용")
            ) from exc
        applied.append("Public Access Block 4개 항목을 활성화했습니다.")

    # 4. Business tags, merged into the existing tag set.
    tag_updates: Dict[str, str] = {}
    if data_type:
        tag_updates["data_type"] = data_type
    if contains_sensitive_data is not None:
        tag_updates["contains_sensitive_data"] = str(contains_sensitive_data).lower()
    if uses_processor is not None:
        tag_updates["uses_processor"] = str(uses_processor).lower()

    if apply_tags and tag_updates:
        existing_tag_response = _read_existing(
            s3_client.get_bucket_tagging,
            {"NoSuchTagSet"},
            "S3 태그",
            Bucket=bucket_name,
        )
        existing_tags = _extract_tags(existing_tag_response or {})
        existing_tags.update(tag_updates)
        try:
            s3_client.put_bucket_tagging(
                Bucket=bucket_name,
                Tagging={
                    "TagSet": [
                        {"Key": key, "Value": value}
                        for key, value in sorted(existing_tags.items())
                    ]
                },
            )
        except Exception as exc:
            raise RuntimeError(_aws_s3_error_message(exc, "S3 태그 적용")) from exc
        applied.append("기존 태그를 유지한 채 업무 속성 태그를 반영했습니다.")

    result = check_s3_bucket_with_client(s3_client, bucket_name, region)
    result["applied_changes"] = applied
    result["warnings"] = list(dict.fromkeys([*skipped, *result["warnings"]]))
    return result


def apply_recommended_s3_settings(
    role_arn: str,
    external_id: str,
    bucket_name: str,
    data_type: str | None,
    contains_sensitive_data: bool | None,
    uses_processor: bool | None,
    region: str | None = None,
    **apply_options: bool,
) -> Dict[str, Any]:
    s3 = build_boto3_client("s3", role_arn, external_id, region or "us-east-1")
    return apply_recommended_s3_settings_with_client(
        s3_client=s3,
        bucket_name=bucket_name,
        region=region,
        data_type=data_type,
        contains_sensitive_data=contains_sensitive_data,
        uses_processor=uses_processor,
        **apply_options,
    )


def build_s3_client_from_access_keys(
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None,
    region: str | None,
    boto3_module=None,
):
    if boto3_module is None:
        try:
            import boto3 as boto3_module  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "AWS 간편 연결에는 boto3가 필요합니다. 백엔드 환경에 boto3를 설치해 주세요."
            ) from exc
    try:
        session = boto3_module.Session(
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            aws_session_token=session_token,
            region_name=region or "us-east-1",
        )
        return session.client("s3")
    except Exception as exc:
        raise RuntimeError(_aws_s3_error_message(exc, "AWS 키 기반 S3 client 생성")) from exc


def check_s3_bucket_with_access_keys(
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None,
    region: str | None,
    bucket_name: str,
) -> Dict[str, Any]:
    s3 = build_s3_client_from_access_keys(
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        session_token=session_token,
        region=region,
    )
    return check_s3_bucket_with_client(s3, bucket_name, region)


def apply_recommended_s3_settings_with_access_keys(
    access_key_id: str,
    secret_access_key: str,
    session_token: str | None,
    region: str | None,
    bucket_name: str,
    data_type: str | None,
    contains_sensitive_data: bool | None,
    uses_processor: bool | None,
    **apply_options: bool,
) -> Dict[str, Any]:
    s3 = build_s3_client_from_access_keys(
        access_key_id=access_key_id,
        secret_access_key=secret_access_key,
        session_token=session_token,
        region=region,
    )
    return apply_recommended_s3_settings_with_client(
        s3_client=s3,
        bucket_name=bucket_name,
        region=region,
        data_type=data_type,
        contains_sensitive_data=contains_sensitive_data,
        uses_processor=uses_processor,
        **apply_options,
    )
