from __future__ import annotations

import hashlib
import hmac
import uuid

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.encoding import b64e
from app.kdf import DEFAULT_KDF_PARAMS
from app.models import User
from app.schemas import (
    AccountResponse,
    AuthResponse,
    KdfParams,
    KdfResponse,
    LoginRequest,
    PublicUser,
    SignupRequest,
)
from app.security import check_verifier, create_access_token, dummy_password_hash, hash_verifier


def decoy_salt(email: str, secret: str) -> bytes:
    digest = hmac.new(
        secret.encode("utf-8"),
        b"coffer-kdf-salt-v1:" + email.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return digest[:16]


def to_account(user: User) -> AccountResponse:
    return AccountResponse(
        id=user.id,
        email=user.email,
        kdf_salt=b64e(user.kdf_salt),
        kdf_params=KdfParams.model_validate(user.kdf_params),
        encrypted_private_keys=b64e(user.encrypted_private_keys),
        mlkem_public_key=b64e(user.mlkem_public_key),
        x25519_public_key=b64e(user.x25519_public_key),
        mldsa_public_key=b64e(user.mldsa_public_key),
    )


def to_public_user(user: User) -> PublicUser:
    return PublicUser(
        id=user.id,
        email=user.email,
        mlkem_public_key=b64e(user.mlkem_public_key),
        x25519_public_key=b64e(user.x25519_public_key),
        mldsa_public_key=b64e(user.mldsa_public_key),
    )


def find_user(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email))


def kdf_for_login(db: Session, email: str, settings: Settings) -> KdfResponse:
    user = find_user(db, email)
    if user is None:
        return KdfResponse(
            kdf_salt=b64e(decoy_salt(email, settings.jwt_secret)),
            kdf_params=KdfParams.model_validate(DEFAULT_KDF_PARAMS),
        )
    return KdfResponse(
        kdf_salt=b64e(user.kdf_salt),
        kdf_params=KdfParams.model_validate(user.kdf_params),
    )


def signup(db: Session, body: SignupRequest, settings: Settings) -> AuthResponse:
    user = User(
        id=uuid.uuid4(),
        email=str(body.email).lower(),
        password_hash=hash_verifier(b64e(body.auth_verifier), settings.bcrypt_rounds),
        kdf_salt=body.kdf_salt,
        kdf_params=body.kdf_params.model_dump(),
        encrypted_private_keys=body.encrypted_private_keys,
        mlkem_public_key=body.mlkem_public_key,
        x25519_public_key=body.x25519_public_key,
        mldsa_public_key=body.mldsa_public_key,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with that email already exists.") from None
    db.refresh(user)
    return AuthResponse(token=create_access_token(user.id, settings), user=to_account(user))


def login(db: Session, body: LoginRequest, settings: Settings) -> AuthResponse:
    user = find_user(db, str(body.email).lower())
    verifier = b64e(body.auth_verifier)
    if user is None:
        check_verifier(verifier, dummy_password_hash(settings.bcrypt_rounds))
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if not check_verifier(verifier, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    return AuthResponse(token=create_access_token(user.id, settings), user=to_account(user))
