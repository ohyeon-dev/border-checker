from fastapi import APIRouter, Depends, Query

from app.core.auth import require_user
from app.schemas.audit import AuditLogEntry
from app.services.audit_log import entries_for_user

router = APIRouter(prefix="/api/v1/audit-logs", tags=["audit"])


@router.get("", response_model=list[AuditLogEntry])
def my_audit_log(
    limit: int = Query(default=50, ge=1, le=200),
    username: str = Depends(require_user),
):
    """The caller's own recent activity, newest first.

    There are no administrator accounts yet, so every user sees only their
    own entries. The full log (all users) is read on the server with
    ``python scripts/audit_log.py show``.
    """
    return entries_for_user(username, limit=limit)
