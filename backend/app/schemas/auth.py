from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    # Length limits only; the exact format is checked by the auth service so
    # a malformed username gets the same answer as a wrong password.
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: int = Field(..., description="Unix time (seconds) when the token expires")
    username: str


class CurrentUserResponse(BaseModel):
    username: str
