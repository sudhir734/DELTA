from fastapi import HTTPException, Request, status

from core.runtime import DeltaRuntime


def get_runtime(request: Request) -> DeltaRuntime:
    runtime = getattr(request.app.state, "runtime", None)
    if not isinstance(runtime, DeltaRuntime):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="DELTA runtime is unavailable.",
        )
    return runtime
