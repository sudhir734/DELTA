import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.auth import ApiKeyAuthenticator
from backend.routes import (
    dashboard,
    dependencies,
    discovery,
    health,
    history,
    intel,
    investigations,
    monitoring,
    reports,
    repos,
    scan,
    vulnerabilities,
)
from backend.routes import status as status_route
from backend.security import RequestSizeLimitMiddleware, SecurityHeadersMiddleware
from bot.config import Settings
from core.runtime import DeltaRuntime, build_runtime
from database.connection import DatabaseError

logger = logging.getLogger(__name__)
if not logging.getLogger().handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s - %(message)s",
    )

_API_DESCRIPTION = (
    "DELTA REST API exposing target validation, VirusTotal threat intelligence, "
    "transparent risk scoring, and isolated per-key scan history.\n\n"
    "## Authentication\n"
    "Protected endpoints (`/status`, `/scan`, `/history`) require an API key "
    "configured in `DELTA_API_KEYS`. Provide it via `X-API-Key: <key>` or "
    "`Authorization: Bearer <key>`. Missing or invalid credentials return `401`."
)


def create_app(
    settings: Settings | None = None,
    *,
    runtime: DeltaRuntime | None = None,
) -> FastAPI:
    """Create and configure the DELTA FastAPI application."""
    resolved_settings = settings or (
        runtime.settings
        if runtime is not None
        else Settings.from_env(require_telegram_token=False)
    )
    resolved_runtime = runtime or build_runtime(resolved_settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            await resolved_runtime.aclose()

    app = FastAPI(
        title="DELTA Threat Intelligence API",
        version=health.APP_VERSION,
        description=_API_DESCRIPTION,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )
    app.state.runtime = resolved_runtime
    app.state.authenticator = ApiKeyAuthenticator(
        resolved_settings.delta_api_keys,
        gateway_keys=resolved_settings.delta_gateway_api_keys,
    )

    app.add_middleware(
        RequestSizeLimitMiddleware,
        max_bytes=resolved_settings.api_max_request_bytes,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    if resolved_settings.api_cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(resolved_settings.api_cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "DELETE"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, _exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": "Invalid request payload or query parameters."},
        )

    @app.exception_handler(DatabaseError)
    async def database_exception_handler(
        _request: Request, exc: DatabaseError
    ) -> JSONResponse:
        logger.error("API database failure (%s).", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service is temporarily unavailable."},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error("Unhandled API exception (%s).", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal server error occurred."},
        )

    app.include_router(health.router)
    app.include_router(status_route.router)
    app.include_router(scan.router)
    app.include_router(history.router)
    app.include_router(reports.router)
    app.include_router(dashboard.router)
    app.include_router(intel.router)
    app.include_router(discovery.router)
    app.include_router(vulnerabilities.router)
    app.include_router(repos.router)
    app.include_router(dependencies.router)
    app.include_router(investigations.investigations_router)
    app.include_router(investigations.intelligence_router)
    app.include_router(monitoring.router)
    return app
