from typing import Any, Dict, Optional

from pydantic import BaseModel


class AuditLogEntry(BaseModel):
    seq: int
    time: str
    user: Optional[str]
    action: str
    outcome: str
    client_ip: Optional[str] = None
    request_id: Optional[str] = None
    details: Dict[str, Any] = {}
