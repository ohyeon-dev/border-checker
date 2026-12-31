"""FastAPI dependency that requires a logged-in user.

Every ``/api/v1`` router except ``/api/v1/auth/login`` is mounted with
``Depends(require_user)``. Endpoints that need the name of the caller (to
record or check who owns a cloud connection or a stored cloud check) declare
the same dependency as a parameter; FastAPI runs it once per request.
"""

from typing import Optional

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.services.auth import verify_token

UNAUTHORIZED_DETAIL = "로그인이 필요합니다. 다시 로그인해 주세요."

_bearer = HTTPBearer(auto_error=False)


def require_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
) -> str:
    username = verify_token(credentials.credentials) if credentials else None
    if username is None:
        raise HTTPException(
            status_code=401,
            detail=UNAUTHORIZED_DETAIL,
            headers={"WWW-Authenticate": "Bearer"},
        )
    return username
