"""Server-side record of cloud facts the backend read itself.

Why this exists: an S3 check returns the discovered facts to the browser, and
the browser later sends them back inside the evaluation request. Anyone
calling the API directly could change ``encryption_at_rest`` to ``true`` on
the way. To close that gap the backend keeps what it read under a random id.
When an evaluation request carries that id, the stored facts are used and the
values in the request cannot override them.

Storage is in memory with a time limit: a restart or an expired record simply
means "run the bucket check again". Only facts that were actually confirmed
(not ``None``) are stored and locked; anything the cloud could not tell stays
a normal user answer.
"""

import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import uuid4

from app.services.audit_log import NotOwnedError
from app.services.pack_loader import load_input_schema

DEFAULT_TTL_SECONDS = 3600
MAX_RECORDS = 500

_RECORDS: Dict[str, Dict[str, Any]] = {}
_LOCK = threading.Lock()


def _ttl_seconds() -> int:
    raw = os.getenv("BORDER_CHECKER_EVIDENCE_TTL_SECONDS", "")
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_TTL_SECONDS
    return value if value > 0 else DEFAULT_TTL_SECONDS


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _purge_expired(now: datetime) -> None:
    expired = [key for key, record in _RECORDS.items() if record["_expires"] <= now]
    for key in expired:
        del _RECORDS[key]


def store_evidence(
    provider: str,
    resource_id: str,
    normalized_data: Dict[str, Any],
    source: str,
    *,
    owner: str,
) -> Dict[str, Any]:
    """Keep the confirmed facts of one cloud check and return its record."""
    if not owner:
        raise ValueError("owner is required")
    now = _now()
    expires = now + timedelta(seconds=_ttl_seconds())
    record = {
        "evidence_id": str(uuid4()),
        "owner": owner,
        "provider": provider,
        "resource_id": resource_id,
        "source": source,
        "checked_at": now.isoformat(),
        "expires_at": expires.isoformat(),
        "facts": {
            field: value for field, value in normalized_data.items() if value is not None
        },
        "_expires": expires,
    }

    with _LOCK:
        _purge_expired(now)
        if len(_RECORDS) >= MAX_RECORDS:
            # Bound memory use: drop the record that expires first.
            oldest = min(_RECORDS, key=lambda key: _RECORDS[key]["_expires"])
            del _RECORDS[oldest]
        _RECORDS[record["evidence_id"]] = record

    return record


def get_evidence(evidence_id: str, *, owner: Optional[str]) -> Dict[str, Any]:
    """Return the caller's stored check. Someone else's id looks like a missing one."""
    now = _now()
    with _LOCK:
        _purge_expired(now)
        record = _RECORDS.get(evidence_id)
    if record is None or not owner or record.get("owner") != owner:
        raise (NotOwnedError if record is not None else ValueError)(
            "클라우드 검사 결과를 찾을 수 없거나 유효 시간이 지났습니다. 버킷 검사를 다시 실행해 주세요."
        )
    return record


def clear_evidence() -> None:
    with _LOCK:
        _RECORDS.clear()


def cloud_fact_aliases(pack_id: str) -> Dict[str, str]:
    """Pack field names for cloud facts, from the input schema.

    The cloud layer uses provider-neutral names (``contains_sensitive_data``);
    a pack whose schema names the same fact differently lists it under
    ``cloud_fact_aliases``.
    """
    return load_input_schema(pack_id).get("cloud_fact_aliases", {})


def facts_for_pack(record: Dict[str, Any], pack_id: str) -> Dict[str, Any]:
    """Stored facts, also under the pack-specific field names."""
    facts = dict(record["facts"])
    for cloud_field, pack_field in cloud_fact_aliases(pack_id).items():
        if cloud_field in record["facts"]:
            facts[pack_field] = record["facts"][cloud_field]
    return facts


def apply_evidence(
    pack_id: str,
    aws_data: Dict[str, Any],
    policy_data: Dict[str, Any],
    record: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Make the stored facts authoritative for this evaluation.

    Returns the adjusted ``aws_data`` and ``policy_data`` plus a summary of
    which fields were taken from the server record and which submitted values
    were replaced because they disagreed with it.
    """
    facts = facts_for_pack(record, pack_id)
    overridden: List[str] = []

    for field, verified_value in facts.items():
        for submitted in (aws_data, policy_data):
            if field in submitted and submitted[field] != verified_value:
                overridden.append(field)

    merged_aws = {**aws_data, **facts}
    # policy_data is applied after aws_data during the merge, so the locked
    # fields are removed from it instead of being allowed to win.
    filtered_policy = {key: value for key, value in policy_data.items() if key not in facts}

    summary = {
        "evidence_id": record["evidence_id"],
        "provider": record["provider"],
        "resource_id": record["resource_id"],
        "source": record["source"],
        "checked_at": record["checked_at"],
        "verified_fields": sorted(facts),
        "overridden_fields": sorted(set(overridden)),
    }
    return merged_aws, filtered_policy, summary
