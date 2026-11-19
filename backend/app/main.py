from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.cloud_connections import router as cloud_connections_router
from app.api.cloud_discovery import router as cloud_discovery_router
from app.api.evaluate import router as evaluate_router
from app.api.merge import router as merge_router
from app.api.packs import router as packs_router
from app.api.report import router as report_router
from app.api.samples import router as samples_router
from app.core.errors import format_validation_errors
from app.core.settings import get_cors_origins
from app.utils.path_helper import get_backend_root

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional at runtime
    load_dotenv = None

if load_dotenv is not None:
    # Makes "copy .env.example to .env" actually work. Variables already set in
    # the real environment win over the file.
    load_dotenv(get_backend_root() / ".env")

app = FastAPI(
    title="Border Checker API",
    version="1.1.0",
    description="Policy-based multi-jurisdiction decision-support API for cross-border data transfer compliance review",
)

# The frontend sends no cookies, so credentials stay disabled and only the
# methods and headers the UI actually uses are allowed.
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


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


app.include_router(merge_router)
app.include_router(packs_router)
app.include_router(evaluate_router)
app.include_router(samples_router)
app.include_router(report_router)
app.include_router(cloud_discovery_router)
app.include_router(cloud_connections_router)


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
