import hmac
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from core.config import settings

_bearer = HTTPBearer(auto_error=False)


async def get_api_role(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    request: Request = None,  # type: ignore[assignment]  # FastAPI fills it; direct calls in tests leave it out
) -> str:
    configured_tokens = {
        "read": settings.PALANTIR_API_READ_TOKEN,
        "analyst": settings.PALANTIR_API_ANALYST_TOKEN,
        "operator": settings.PALANTIR_API_OPERATOR_TOKEN,
        "admin": settings.PALANTIR_API_ADMIN_TOKEN,
        "enroll": settings.PALANTIR_API_ENROLL_TOKEN,
    }
    active_tokens = [(role, token) for role, token in configured_tokens.items() if token]

    if not active_tokens:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    if len({token for _, token in active_tokens}) != len(active_tokens):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication tokens must be distinct",
        )
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Tokens being retired still open the door for their own role until the operator removes them.
    for role, token in active_tokens + settings.previous_tokens:
        if hmac.compare_digest(
            credentials.credentials.encode("utf-8"), token.encode("utf-8")
        ):
            if request is not None:
                request.state.api_role = role  # read back by the audit trail
            return role

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid bearer token",
        headers={"WWW-Authenticate": "Bearer"},
    )


# Each level may do what the ones before it may. "enroll" is not on this ladder: it can only register a host.
LEVELS = ("read", "analyst", "operator", "admin")


def _at_least(level: str, detail: str):
    async def check(role: str = Depends(get_api_role)) -> None:
        if role not in LEVELS or LEVELS.index(role) < LEVELS.index(level):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=detail)

    return check


require_read = _at_least("read", "Read access required")
# Takes evidence out of the system: capture and carved-file downloads, reassembled streams, the report.
require_analyst = _at_least("analyst", "Evidence access required")
# Acts on a host (kill, stop, start, capture control) or reads from inside a container.
require_operator = _at_least("operator", "Host-control access required")
require_admin = _at_least("admin", "Node-management access required")


async def require_node_enrollment(role: str = Depends(get_api_role)) -> str:
    if role not in {"admin", "enroll"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Node-enrollment access required",
        )
    return role
