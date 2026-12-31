from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import require_user
from app.schemas.auth import CurrentUserResponse, LoginRequest, LoginResponse
from app.services.audit_log import record
from app.services.auth import LoginLocked, authenticate, issue_token

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

LOGIN_FAILED_DETAIL = "사용자 이름 또는 비밀번호가 올바르지 않습니다."
LOGIN_LOCKED_DETAIL = "로그인 실패가 많아 잠시 잠겼습니다. 몇 분 뒤 다시 시도해 주세요."


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest):
    username = payload.username.strip().lower()
    try:
        ok = authenticate(username, payload.password)
    except LoginLocked as e:
        record("auth.login", username, "denied", reason="locked")
        raise HTTPException(status_code=429, detail=LOGIN_LOCKED_DETAIL) from e
    if not ok:
        # Same answer for an unknown user and a wrong password. The audit log
        # keeps the attempted name (never the password) to spot guessing.
        record("auth.login", username, "failure", reason="bad_credentials")
        raise HTTPException(status_code=401, detail=LOGIN_FAILED_DETAIL)
    token = issue_token(username)
    record("auth.login", username, "success")
    return LoginResponse(
        access_token=token["access_token"],
        expires_at=token["expires_at"],
        username=username,
    )


@router.get("/me", response_model=CurrentUserResponse)
def current_user(username: str = Depends(require_user)):
    return CurrentUserResponse(username=username)
