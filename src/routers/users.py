"""Administrative user account endpoints protected by JWT RBAC."""

from math import ceil
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from src.core.database import get_db
from src.schemas.user import PaginatedUsersResponse, UserResponse, UserStatusUpdate
from src.services.jwt_service import InvalidTokenError, TokenExpiredError, decode_token
from src.services.user_service import UserNotFoundError, list_users, update_user_status


router = APIRouter(prefix="/api/v1/auth/users", tags=["users"])
bearer_scheme = HTTPBearer(auto_error=False)


def _require_admin_with_any_scope(
    credentials: HTTPAuthorizationCredentials | None,
    required_scopes: set[str],
) -> dict[str, Any]:
    """Require a valid ADMIN access token holding at least one authorized scope."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_token(credentials.credentials)
    except TokenExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token signature or claims",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type: access token required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_scopes = payload.get("scope", "")
    scopes = set(raw_scopes.split()) if isinstance(raw_scopes, str) else set()
    if payload.get("role") != "ADMIN" or not (scopes & required_scopes):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions",
        )

    return payload


def require_user_directory_admin(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> dict[str, Any]:
    """Require a valid ADMIN access token to search/list platform users."""
    return _require_admin_with_any_scope(
        credentials,
        {"user:status:write", "audit:read"},
    )


def require_user_status_admin(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> dict[str, Any]:
    """Require a valid ADMIN access token with user status write scope."""
    return _require_admin_with_any_scope(credentials, {"user:status:write"})


def _parse_extra_user_ids(raw_values: list[str] | None) -> list[UUID] | None:
    """Parse repeated or comma-separated UUID query values into validated UUID instances."""
    if not raw_values:
        return None
    parsed: list[UUID] = []
    for entry in raw_values:
        for part in entry.split(","):
            cleaned = part.strip()
            if not cleaned:
                continue
            try:
                parsed.append(UUID(cleaned))
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT
                    if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT")
                    else 422,
                    detail=f"Invalid UUID in extra_user_ids: {cleaned}",
                ) from exc
    return parsed or None


@router.get(
    "",
    response_model=PaginatedUsersResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {"description": "Missing or invalid access token"},
        403: {"description": "Insufficient permissions"},
    },
)
@router.get(
    "/",
    response_model=PaginatedUsersResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
async def list_platform_users(
    db: Annotated[AsyncSession, Depends(get_db)],
    _admin: Annotated[dict[str, Any], Depends(require_user_directory_admin)],
    q: Annotated[str | None, Query(max_length=120)] = None,
    role: Annotated[Literal["STUDENT", "COMPANY", "ADMIN"] | None, Query()] = None,
    is_active: Annotated[bool | None, Query()] = None,
    extra_user_ids: Annotated[list[str] | None, Query()] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> PaginatedUsersResponse:
    """List or search persisted users for administrative moderation."""
    parsed_extra_ids = _parse_extra_user_ids(extra_user_ids)
    users, total = await list_users(
        db,
        q=q,
        role=role,
        is_active=is_active,
        extra_user_ids=parsed_extra_ids,
        page=page,
        limit=limit,
    )
    pages = max(1, ceil(total / limit)) if total > 0 else 1
    return PaginatedUsersResponse(
        items=[UserResponse.model_validate(user) for user in users],
        total=total,
        page=page,
        limit=limit,
        pages=pages,
    )


@router.patch(
    "/{user_id}/status",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    responses={
        401: {"description": "Missing or invalid access token"},
        403: {"description": "Insufficient permissions"},
        404: {"description": "User not found"},
    },
)
async def change_user_status(
    user_id: UUID,
    payload: UserStatusUpdate,
    db: Annotated[AsyncSession, Depends(get_db)],
    _admin: Annotated[dict[str, Any], Depends(require_user_status_admin)],
) -> UserResponse:
    """Activate or suspend a user account as an authorized administrator."""
    try:
        return await update_user_status(db, user_id, payload)
    except UserNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        ) from exc
