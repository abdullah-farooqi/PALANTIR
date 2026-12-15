"""Case work on an investigation: its status, owner and tags, and the notes analysts leave on it."""
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.api_auth import require_analyst
from core.audit import actor_of
from core.database import get_session
from models.investigation import AgentInvestigation, InvestigationComment

router = APIRouter(prefix="/investigations", tags=["Cases"])

MAX_NOTES_SHOWN = 500

Tag = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=32, pattern=r"^[A-Za-z0-9 _.:-]+$")]


class CaseUpdate(BaseModel):
    """A field left out stays as it was. Only the assignee can be cleared, by sending null."""

    model_config = ConfigDict(extra="forbid")

    case_status: Literal["new", "in_progress", "closed"] | None = None
    assignee: Annotated[str, StringConstraints(strip_whitespace=True, max_length=64)] | None = None
    tags: list[Tag] | None = Field(default=None, max_length=10)


class NoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]


async def _investigation(session: AsyncSession, investigation_id: int) -> AgentInvestigation:
    row = await session.get(AgentInvestigation, investigation_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found")
    return row


def _note(row: InvestigationComment) -> dict[str, Any]:
    return {"id": row.id, "author": row.author, "body": row.body, "created_at": row.created_at.isoformat()}


@router.patch("/{investigation_id}/case")
async def update_case(
    body: CaseUpdate,
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> dict[str, Any]:
    row = await _investigation(session, investigation_id)
    if body.case_status is not None:
        row.case_status = body.case_status
    if "assignee" in body.model_fields_set:
        row.assignee = body.assignee or None
    if body.tags is not None:
        row.tags = list(dict.fromkeys(body.tags))
    await session.commit()
    return {"case_status": row.case_status, "assignee": row.assignee, "tags": row.tags}


@router.get("/{investigation_id}/comments")
async def list_comments(
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
) -> list[dict[str, Any]]:
    await _investigation(session, investigation_id)
    rows = (await session.execute(
        select(InvestigationComment).where(InvestigationComment.investigation_id == investigation_id)
        .order_by(InvestigationComment.id).limit(MAX_NOTES_SHOWN)
    )).scalars().all()
    return [_note(r) for r in rows]


@router.post("/{investigation_id}/comments", status_code=status.HTTP_201_CREATED)
async def add_comment(
    body: NoteCreate,
    request: Request,
    investigation_id: int = Path(..., ge=1),
    session: AsyncSession = Depends(get_session),
    _role: None = Depends(require_analyst),
) -> dict[str, Any]:
    await _investigation(session, investigation_id)
    # Behind the sign-in proxy the author is the person; otherwise the role stands in for a name.
    note = InvestigationComment(investigation_id=investigation_id, body=body.body,
                                author=actor_of(request) or getattr(request.state, "api_role", None))
    session.add(note)
    await session.commit()
    await session.refresh(note)
    return _note(note)
