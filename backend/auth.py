import hashlib
import hmac
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from backend.security import emit_security_event

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
_BEARER_SCHEME = HTTPBearer(auto_error=False)
_TG_USER_HEADER = "X-DELTA-Telegram-User-Id"
_TG_USER_ID_RE = re.compile(r"^[1-9][0-9]{0,18}$")


@dataclass(frozen=True)
class ApiIdentity:
    """Authenticated API client identity (never contains raw secret keys)."""

    identity_id: str
    rate_limit_key: str
    telegram_user_id: int | None = None
    is_gateway: bool = False


class ApiKeyAuthenticator:
    """Constant-time multi-key API authenticator with isolated ownership IDs."""

    def __init__(
        self,
        api_keys: Sequence[str],
        *,
        gateway_keys: Sequence[str] = (),
    ) -> None:
        cleaned = [key.strip() for key in api_keys if isinstance(key, str) and key.strip()]
        # Deduplicate while preserving deterministic order.
        self._keys: tuple[str, ...] = tuple(dict.fromkeys(cleaned))
        cleaned_gw = [
            key.strip() for key in gateway_keys if isinstance(key, str) and key.strip()
        ]
        self._gateway_keys: tuple[str, ...] = tuple(dict.fromkeys(cleaned_gw))

    @property
    def is_configured(self) -> bool:
        return bool(self._keys)

    def authenticate(self, candidate: str | None) -> ApiIdentity | None:
        if not self._keys or not isinstance(candidate, str):
            return None
        provided = candidate.strip()
        if not provided:
            return None

        matched_key: str | None = None
        for configured_key in self._keys:
            if hmac.compare_digest(provided, configured_key):
                matched_key = configured_key

        if matched_key is None:
            return None

        is_gateway = any(
            hmac.compare_digest(matched_key, gw_key)
            for gw_key in self._gateway_keys
        )
        digest = hashlib.sha256(matched_key.encode("utf-8")).hexdigest()[:16]
        identity_id = f"api_{digest}"
        return ApiIdentity(
            identity_id=identity_id,
            rate_limit_key=f"api:{identity_id}",
            is_gateway=is_gateway,
        )


def get_authenticator(request: Request) -> ApiKeyAuthenticator:
    authenticator = getattr(request.app.state, "authenticator", None)
    if not isinstance(authenticator, ApiKeyAuthenticator):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is unavailable.",
        )
    return authenticator


async def require_api_identity(
    request: Request,
    authenticator: Annotated[ApiKeyAuthenticator, Depends(get_authenticator)],
    header_key: Annotated[str | None, Security(_API_KEY_HEADER)] = None,
    bearer: Annotated[
        HTTPAuthorizationCredentials | None, Security(_BEARER_SCHEME)
    ] = None,
) -> ApiIdentity:
    """Authenticate an API request via X-API-Key or Bearer token."""
    candidate = header_key if header_key is not None else (
        bearer.credentials if bearer is not None else None
    )
    identity = authenticator.authenticate(candidate)
    if identity is None:
        reason = (
            "Missing API key." if candidate is None else "Invalid API key."
        )
        await emit_security_event(
            request,
            event_type="auth_failure",
            status_code=status.HTTP_401_UNAUTHORIZED,
            diagnostic_message=f"Authentication rejected on {request.url.path}: {reason}",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_tg_header = request.headers.get(_TG_USER_HEADER)
    if raw_tg_header is not None and raw_tg_header.strip():
        if not identity.is_gateway:
            await emit_security_event(
                request,
                event_type="auth_failure",
                status_code=status.HTTP_403_FORBIDDEN,
                identity_id=identity.identity_id,
                diagnostic_message="Non-gateway API key attempted Telegram user delegation.",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="API key is not authorized for Telegram gateway delegation.",
            )
        cleaned_tg = raw_tg_header.strip()
        if not _TG_USER_ID_RE.fullmatch(cleaned_tg):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid X-DELTA-Telegram-User-Id header.",
            )
        tg_user_id = int(cleaned_tg)
        return ApiIdentity(
            identity_id=f"tg_gw_{tg_user_id}",
            rate_limit_key=f"tg:{tg_user_id}",
            telegram_user_id=tg_user_id,
            is_gateway=True,
        )

    return identity
