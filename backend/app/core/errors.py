"""Shared error handling for the API layer.

Two rules are enforced here:

1. Unexpected errors are logged on the server and answered with a fixed
   message. Exception text (file paths, AWS ARNs, SDK internals) is never sent
   to the client.
2. Request validation errors are answered as one readable string and never
   echo the submitted values back, because a request body can contain an AWS
   secret access key.
"""

import logging
from typing import Any, Iterable, Mapping

from fastapi import HTTPException

logger = logging.getLogger("border_checker")

INTERNAL_ERROR_DETAIL = (
    "서버 내부 오류가 발생했습니다. 문제가 계속되면 서버 로그를 확인해 주세요."
)

_VALIDATION_MESSAGES = {
    "missing": "필수 값이 없습니다",
    "string_pattern_mismatch": "형식이 올바르지 않습니다",
    "string_too_short": "값이 너무 짧습니다",
    "string_too_long": "값이 너무 깁니다",
    "string_type": "문자열이어야 합니다",
    "bool_type": "true/false 값이어야 합니다",
    "bool_parsing": "true/false 값이어야 합니다",
    "dict_type": "객체(JSON object)여야 합니다",
    "literal_error": "허용되지 않는 값입니다",
    "json_invalid": "JSON 형식이 올바르지 않습니다",
    "extra_forbidden": "허용되지 않는 필드입니다",
}


def internal_error(error: Exception, context: str) -> HTTPException:
    """Log ``error`` with a traceback and return a generic 500 response."""
    logger.error("Unhandled error during %s", context, exc_info=error)
    return HTTPException(status_code=500, detail=INTERNAL_ERROR_DETAIL)


def upstream_error(error: Exception, context: str, detail: str) -> HTTPException:
    """Log an unexpected cloud/SDK error and return a fixed 400 message."""
    logger.warning("Upstream error during %s", context, exc_info=error)
    return HTTPException(status_code=400, detail=detail)


def format_validation_errors(errors: Iterable[Mapping[str, Any]]) -> str:
    """Build one user-facing string from pydantic validation errors.

    Only the field location and the error type are used. The ``input`` and
    ``ctx`` entries are dropped so submitted values are not reflected.
    """
    parts = []
    for error in errors:
        location = [
            str(item)
            for item in error.get("loc", ())
            if item not in ("body", "query", "path")
        ]
        field = ".".join(location) or "요청 본문"
        message = _VALIDATION_MESSAGES.get(
            str(error.get("type", "")), "값이 올바르지 않습니다"
        )
        parts.append(f"{field}: {message}")

    unique_parts = list(dict.fromkeys(parts))
    return "입력값을 확인해 주세요. " + "; ".join(unique_parts)
