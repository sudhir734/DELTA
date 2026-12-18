from datetime import UTC, datetime

from fastapi import APIRouter

from backend.schemas import HealthResponse

router = APIRouter(tags=["Health"])

APP_NAME = "DELTA"
APP_VERSION = "0.5.0"


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service liveness check",
    description="Public liveness probe returning service status, version, and UTC time.",
)
async def get_health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        app=APP_NAME,
        version=APP_VERSION,
        timestamp=datetime.now(UTC),
    )
