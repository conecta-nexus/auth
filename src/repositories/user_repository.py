"""Database operations for persisted user accounts."""

from uuid import UUID

from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.user import User
from src.schemas.user import UserCreate


class UserRepository:
    """Stateless SQLAlchemy repository for users."""

    @staticmethod
    async def get_by_email(db: AsyncSession, email: str) -> User | None:
        """Return a user matching an email case-insensitively."""
        normalized_email = email.strip().lower()
        statement = select(User).where(func.lower(User.email) == normalized_email)
        result = await db.execute(statement)
        return result.scalar_one_or_none()

    @staticmethod
    async def get_by_id(db: AsyncSession, user_id: UUID) -> User | None:
        """Return a user matching its UUID primary key."""
        statement = select(User).where(User.id == user_id)
        result = await db.execute(statement)
        return result.scalar_one_or_none()

    @staticmethod
    async def list_users(
        db: AsyncSession,
        *,
        q: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        extra_user_ids: list[UUID] | None = None,
        skip: int = 0,
        limit: int = 20,
    ) -> tuple[list[User], int]:
        """Return paginated users filtered by query, role, active state, or extra UUIDs."""
        conditions = []
        if role:
            conditions.append(User.role == role)
        if is_active is not None:
            conditions.append(User.is_active.is_(is_active))

        cleaned_q = q.strip() if q else ""
        if cleaned_q:
            pattern = f"%{cleaned_q}%"
            search_clauses = [
                User.email.ilike(pattern),
                cast(User.id, String).ilike(pattern),
            ]
            if extra_user_ids:
                search_clauses.append(User.id.in_(extra_user_ids))
            conditions.append(or_(*search_clauses))
        elif extra_user_ids:
            conditions.append(User.id.in_(extra_user_ids))

        total_stmt = select(func.count()).select_from(User)
        items_stmt = (
            select(User)
            .order_by(User.created_at.desc(), User.id.desc())
            .offset(skip)
            .limit(limit)
        )
        if conditions:
            total_stmt = total_stmt.where(*conditions)
            items_stmt = items_stmt.where(*conditions)

        total_result = await db.execute(total_stmt)
        total = int(total_result.scalar_one() or 0)
        items_result = await db.execute(items_stmt)
        return list(items_result.scalars().all()), total

    @staticmethod
    async def create(
        db: AsyncSession,
        user_in: UserCreate,
        hashed_password: str,
    ) -> User:
        """Add a validated user to the current transaction without committing."""
        user = User(
            email=str(user_in.email),
            password_hash=hashed_password,
            role=user_in.role,
            is_active=True,
            is_email_verified=False,
        )
        db.add(user)
        await db.flush()
        await db.refresh(user)
        return user
