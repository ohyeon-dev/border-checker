import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlencode
from uuid import uuid4

from app.services.audit_log import NotOwnedError


STORE_PATH = Path(__file__).resolve().parents[2] / "data" / "cloud_connections.json"
DEFAULT_TEMPLATE_URL = (
    "https://example.com/aws_border_checker_role.yaml"
)

# FastAPI runs sync endpoints in a thread pool. Every read-modify-write of the
# JSON store happens under this lock so two requests cannot lose each other's
# update.
_STORE_LOCK = threading.RLock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_store() -> Dict[str, Dict[str, Any]]:
    if not STORE_PATH.exists():
        return {}
    try:
        return json.loads(STORE_PATH.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def _write_store(store: Dict[str, Dict[str, Any]]) -> None:
    STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
    # Write to a temporary file and swap it in, so a crash in the middle of a
    # write cannot leave a half-written (unparseable) store behind.
    temp_path = STORE_PATH.with_name(STORE_PATH.name + ".tmp")
    temp_path.write_text(
        json.dumps(store, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(temp_path, STORE_PATH)


def get_aws_backend_principal_arn() -> str:
    return os.getenv(
        "BORDER_CHECKER_AWS_PRINCIPAL_ARN",
        "arn:aws:iam::000000000000:role/BorderCheckerBackendRole",
    )


def get_aws_cloudformation_template_url() -> str:
    return os.getenv(
        "BORDER_CHECKER_AWS_CFN_TEMPLATE_URL",
        DEFAULT_TEMPLATE_URL,
    )


def build_quick_create_url(
    connection_name: str,
    region: str,
    external_id: str,
    bucket_name: str | None = None,
    enable_remediation: bool = False,
) -> str:
    stack_name = f"border-checker-{connection_name}".replace("_", "-")
    params = {
        "templateURL": get_aws_cloudformation_template_url(),
        "stackName": stack_name,
        "param_BorderCheckerAwsPrincipalArn": get_aws_backend_principal_arn(),
        "param_ExternalId": external_id,
        # EnableRemediation defaults to false in the template; pass it
        # explicitly so the "apply recommended settings" step works when asked.
        "param_EnableRemediation": "true" if enable_remediation else "false",
    }
    if bucket_name:
        # DemoBucketArn is a required template parameter.
        params["param_DemoBucketArn"] = f"arn:aws:s3:::{bucket_name.strip()}"
    query = urlencode(params)
    return f"https://{region}.console.aws.amazon.com/cloudformation/home?region={region}#/stacks/quickcreate?{query}"


CONNECTION_NOT_FOUND = "AWS 연결 정보를 찾을 수 없습니다. 연결 시작을 다시 진행해 주세요."


def _owned_by(record: Any, owner: str) -> bool:
    # Records written before login existed have no owner and are reachable by
    # no one (fail closed). They can be recreated with the connection flow.
    return isinstance(record, dict) and bool(owner) and record.get("owner") == owner


def create_aws_connection(connection_name: str, region: str, *, owner: str) -> Dict[str, Any]:
    if not owner:
        raise ValueError("owner is required")
    connection_id = str(uuid4())
    external_id = str(uuid4())
    record = {
        "connection_id": connection_id,
        "owner": owner,
        "connection_name": connection_name,
        "provider": "aws",
        "region": region,
        "external_id": external_id,
        "role_arn": None,
        "status": "pending",
        "created_at": _now(),
        "updated_at": _now(),
    }
    with _STORE_LOCK:
        store = _read_store()
        store[connection_id] = record
        _write_store(store)
    return record


def get_connection(connection_id: str, *, owner: str) -> Dict[str, Any]:
    """Return the caller's connection.

    Someone else's connection gets exactly the same error as a missing one,
    so a connection id cannot be used to learn that a connection exists.
    """
    with _STORE_LOCK:
        record = _read_store().get(connection_id)
    if not _owned_by(record, owner):
        raise (NotOwnedError if record else ValueError)(CONNECTION_NOT_FOUND)
    return record


def update_connection(connection_id: str, *, owner: str, **updates: Any) -> Dict[str, Any]:
    updates.pop("owner", None)  # ownership never changes
    with _STORE_LOCK:
        store = _read_store()
        if not _owned_by(store.get(connection_id), owner):
            raise (NotOwnedError if connection_id in store else ValueError)(CONNECTION_NOT_FOUND)
        store[connection_id].update(updates)
        store[connection_id]["updated_at"] = _now()
        _write_store(store)
        return store[connection_id]
