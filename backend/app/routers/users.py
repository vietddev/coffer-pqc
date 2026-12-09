from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models import User
from app.routers.auth import parse_email
from app.schemas import PublicUser
from app.services.accounts import find_user, to_public_user

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/lookup", response_model=PublicUser)
def lookup_user(
    email: str,
    db: Annotated[Session, Depends(get_db)],
    _: Annotated[User, Depends(get_current_user)],
) -> PublicUser:
    user = find_user(db, parse_email(email))
    if user is None:
        raise HTTPException(status_code=404, detail="No account uses that email.")
    return to_public_user(user)
