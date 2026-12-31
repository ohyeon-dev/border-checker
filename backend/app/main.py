from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from uuid import uuid4

from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.cloud_connections import router as cloud_connections_router
from app.api.cloud_discovery import router as cloud_discovery_router
from app.api.evaluate import router as evaluate_router
from app.api.merge import router as merge_router
from app.api.packs import router as packs_router
from app.api.report import router as report_router
from app.api.samples import router as samples_router
from app.core.auth import require_user
from app.core.errors import format_validation_errors
from app.core.settings import get_cors_origins, load_env_file
from app.services.audit_log import request_context
from app.utils.path_helper import get_backend_root

# Makes "copy .env.example to .env" actually work: real environment variables
# win over the file, and empty lines in the file count as "not set".
load_env_file(get_backend_root() / ".env")

app = FastAPI(
    title="Border Checker API",
    version="1.1.0",
    description="Policy-based multi-jurisdiction decision-support API for cross-border data transfer compliance review",
)

# The frontend sends its access token in the Authorization header, not in a
# cookie, so credentials stay disabled and only the methods and headers the UI
# actually uses are allowed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def attach_request_context(request: Request, call_next):
    # A fresh id per request, never taken from the client, so audit log
    # entries and server logs can be matched to one request. The client IP is
    # the direct peer; behind a reverse proxy configure uvicorn's
    # --proxy-headers so it is the real client and not the proxy.
    request_id = uuid4().hex
    token = request_context.set(
        {
            "request_id": request_id,
            "client_ip": request.client.host if request.client else None,
        }
    )
    try:
        response = await call_next(request)
    finally:
        request_context.reset(token)
    response.headers["X-Request-ID"] = request_id
    return response


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    # FastAPI's default 422 body includes the rejected input. For the access
    # key endpoints that input is the whole request body, secret key included,
    # so only field names and error types are returned.
    return JSONResponse(
        status_code=422,
        content={"detail": format_validation_errors(exc.errors())},
    )


# Login is the only API route open to anonymous callers. ``/`` and ``/health``
# below reveal nothing and stay open for load balancer health checks.
app.include_router(auth_router)

_LOGIN_REQUIRED = [Depends(require_user)]
for router in (
    audit_router,
    merge_router,
    packs_router,
    evaluate_router,
    samples_router,
    report_router,
    cloud_discovery_router,
    cloud_connections_router,
):
    app.include_router(router, dependencies=_LOGIN_REQUIRED)


@app.get("/")
def read_root():
    return {
        "project": "Border Checker",
        "status": "ok",
        "message": "Backend is running",
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
