from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.schemas import AuthResponse, KdfResponse, LoginRequest, SignupRequest
from app.services import accounts

router = APIRouter(prefix="/auth", tags=["auth"])
_email = TypeAdapter(EmailStr)


def parse_email(value: str) -> str:
    try:
        parsed = _email.validate_python(value.strip().lower())
    except ValidationError:
        raise HTTPException(status_code=400, detail="Enter a valid email address.") from None
    return str(parsed).lower()


@router.get("/kdf", response_model=KdfResponse)
def kdf_params(
    email: str,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> KdfResponse:
    return accounts.kdf_for_login(db, parse_email(email), settings)


@router.post("/signup", response_model=AuthResponse, status_code=201)
def signup(
    body: SignupRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthResponse:
    return accounts.signup(db, body, settings)


@router.post("/login", response_model=AuthResponse)
def login(
    body: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AuthResponse:
    return accounts.login(db, body, settings)
