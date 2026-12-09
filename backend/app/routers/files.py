import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db import get_db
from app.deps import get_current_user, get_storage
from app.models import User
from app.schemas import (
    CompleteRequest,
    FileDetail,
    FileListResponse,
    InitiateRequest,
    InitiateResponse,
    ShareRequest,
    UnshareRequest,
)
from app.services import files as file_service
from app.storage import Storage

router = APIRouter(prefix="/files", tags=["files"])


@router.get("", response_model=FileListResponse)
def list_files(
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
) -> FileListResponse:
    return file_service.list_files(db, user)


@router.post("/uploads", response_model=InitiateResponse, status_code=201)
def initiate_upload(
    body: InitiateRequest,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> InitiateResponse:
    return file_service.initiate_upload(db, storage, user, body, settings)


@router.post("/{file_id}/complete", response_model=FileDetail)
def complete_upload(
    file_id: uuid.UUID,
    body: CompleteRequest,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileDetail:
    return file_service.complete_upload(db, storage, user, file_id, body, settings.presign_ttl_seconds)


@router.get("/{file_id}", response_model=FileDetail)
def get_file(
    file_id: uuid.UUID,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileDetail:
    return file_service.file_detail(db, storage, user, file_id, settings.presign_ttl_seconds)


@router.post("/{file_id}/shares", response_model=FileDetail, status_code=201)
def share_file(
    file_id: uuid.UUID,
    body: ShareRequest,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileDetail:
    return file_service.share_file(db, storage, user, file_id, body, settings.presign_ttl_seconds)


@router.post("/{file_id}/unshare", response_model=FileDetail)
def unshare_file(
    file_id: uuid.UUID,
    body: UnshareRequest,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileDetail:
    return file_service.unshare_file(db, storage, user, file_id, body, settings.presign_ttl_seconds)


@router.delete("/{file_id}", status_code=204)
def delete_file(
    file_id: uuid.UUID,
    db: Annotated[Session, Depends(get_db)],
    user: Annotated[User, Depends(get_current_user)],
    storage: Annotated[Storage, Depends(get_storage)],
) -> Response:
    file_service.delete_file(db, storage, user, file_id)
    return Response(status_code=204)
