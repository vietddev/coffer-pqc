from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache

import bcrypt
import jwt
from fastapi import HTTPException

from app.config import Settings


def hash_verifier(verifier: str, rounds: int) -> str:
    # The verifier is already a 32-byte HKDF output, encoded as unpadded
    # base64url (43 ASCII bytes), comfortably under bcrypt's 72-byte limit.
    hashed = bcrypt.hashpw(verifier.encode("utf-8"), bcrypt.gensalt(rounds=rounds))
    return hashed.decode("ascii")


def check_verifier(verifier: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(verifier.encode("utf-8"), password_hash.encode("ascii"))
    except ValueError:
        return False


@lru_cache
def dummy_password_hash(rounds: int) -> str:
    """Spent on unknown emails so a missing account costs a bcrypt compare too."""
    return hash_verifier("coffer-timing-pad", rounds)


def create_access_token(user_id: uuid.UUID, settings: Settings) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=settings.jwt_ttl_seconds)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_access_token(token: str, settings: Settings) -> uuid.UUID:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
        return uuid.UUID(str(payload["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc
