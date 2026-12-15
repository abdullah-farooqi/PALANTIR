"""Saved views: a name for the filters on one analysis table, so a search can be run again with one click."""
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_analyst
from core.audit import actor_of
from core.database import get_session
from models.saved_view import SavedView

router = APIRouter(prefix="/views", tags=["Saved views"])

MAX_VIEWS_PER_OWNER = 100
MAX_FILTERS = 10
Key = Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")]
Value = Annotated[str, StringConstraints(max_length=200)] | int | bool | None


class ViewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    tab: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")]
    filters: dict[Key, Value]
    shared: bool = False

    @field_validator("filters")
    @classmethod
    def _few(cls, filters: dict) -> dict:
        if len(filters) > MAX_FILTERS:
            raise ValueError(f"at most {MAX_FILTERS} filters")
        return filters


def _who(request: Request) -> str:
    """The person behind the sign-in proxy, or the role when there is none."""
    return actor_of(request) or getattr(request.state, "api_role", None) or "unknown"


def _item(row: SavedView, me: str) -> dict[str, Any]:
    return {"id": row.id, "name": row.name, "tab": row.tab, "filters": row.filters, "shared": row.shared, "mine": row.owner == me}


@router.get("")
async def list_views(
    request: Request,
    tab: str = Query(..., pattern=r"^[a-z_]{1,32}$"),
    session: AsyncSession = Depends(get_session),
) -> list[dict[str, Any]]:
    me = _who(request)
    rows = (await session.execute(
        select(SavedView).where(SavedView.tab == tab, or_(SavedView.shared.is_(True), SavedView.owner == me)).order_by(SavedView.name, SavedView.id)
    )).scalars().all()
    return [_item(r, me) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
async def save_view(
    body: ViewIn,
    request: Request,
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> dict[str, Any]:
    """Saving a name you already used on this table replaces that view."""
    me = _who(request)
    row = (await session.execute(select(SavedView).where(
        SavedView.owner == me, SavedView.tab == body.tab, SavedView.name == body.name))).scalar_one_or_none()
    if row is None:
        owned = (await session.execute(select(func.count()).select_from(SavedView).where(SavedView.owner == me))).scalar_one()
        if owned >= MAX_VIEWS_PER_OWNER:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"You already have {MAX_VIEWS_PER_OWNER} saved views. Delete some first.")
        row = SavedView(owner=me, name=body.name, tab=body.tab)
        session.add(row)
    row.filters, row.shared = body.filters, body.shared
    await session.commit()
    await session.refresh(row)
    return _item(row, me)


@router.delete("/{view_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_view(
    request: Request,
    view_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> None:
    row = await session.get(SavedView, view_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="View not found")
    if row.owner != _who(request) and getattr(request.state, "api_role", None) != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the person who saved a view, or an admin, can delete it")
    await session.delete(row)
    await session.commit()
