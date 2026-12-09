from __future__ import annotations

import uuid

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.encoding import b64e
from app.models import FileWrap, StoredFile, User
from app.schemas import (
    CompleteRequest,
    FileDetail,
    FileListResponse,
    FileSummary,
    InitiateRequest,
    InitiateResponse,
    RecipientBrief,
    ShareRequest,
    UnshareRequest,
    WrapResponse,
)
from app.services.accounts import find_user
from app.sizes import MAX_LISTED_FILES, MAX_PENDING_UPLOADS
from app.storage import Storage, StorageError


def _not_found() -> HTTPException:
    return HTTPException(status_code=404, detail="File not found.")


def _summary(row: StoredFile, owner: User, recipients: list[RecipientBrief]) -> FileSummary:
    return FileSummary(
        id=row.id,
        filename=row.filename,
        content_type=row.content_type,
        plaintext_size=row.plaintext_size,
        ciphertext_size=row.ciphertext_size,
        created_at=row.created_at,
        owner_id=owner.id,
        owner_email=owner.email,
        owner_mldsa_public_key=b64e(owner.mldsa_public_key),
        recipients=recipients,
    )


def _wrap_response(wrap: FileWrap, recipient: User) -> WrapResponse:
    return WrapResponse(
        recipient_id=recipient.id,
        recipient_email=recipient.email,
        mlkem_ciphertext=b64e(wrap.mlkem_ciphertext),
        x25519_ephemeral_public=b64e(wrap.x25519_ephemeral_public),
        wrap_nonce=b64e(wrap.wrap_nonce),
        wrapped_key=b64e(wrap.wrapped_key),
    )


def list_files(db: Session, user: User) -> FileListResponse:
    mine = list(
        db.scalars(
            select(StoredFile)
            .where(StoredFile.owner_id == user.id, StoredFile.status == "ready")
            .order_by(StoredFile.created_at.desc())
            .limit(MAX_LISTED_FILES)
        ).all()
    )
    shared = list(
        db.scalars(
            select(StoredFile)
            .join(FileWrap, FileWrap.file_id == StoredFile.id)
            .where(
                FileWrap.recipient_id == user.id,
                StoredFile.owner_id != user.id,
                StoredFile.status == "ready",
            )
            .order_by(StoredFile.created_at.desc())
            .limit(MAX_LISTED_FILES)
        ).all()
    )

    recipients_by_file: dict[uuid.UUID, list[RecipientBrief]] = {row.id: [] for row in mine}
    if mine:
        pairs = db.execute(
            select(FileWrap.file_id, User.id, User.email)
            .join(User, User.id == FileWrap.recipient_id)
            .where(
                FileWrap.file_id.in_([row.id for row in mine]),
                FileWrap.recipient_id != user.id,
            )
            .order_by(User.email)
        ).all()
        for file_id, recipient_id, email in pairs:
            recipients_by_file[file_id].append(RecipientBrief(id=recipient_id, email=email))

    owners: dict[uuid.UUID, User] = {}
    if shared:
        owners = {
            owner.id: owner
            for owner in db.scalars(select(User).where(User.id.in_({row.owner_id for row in shared})))
        }

    return FileListResponse(
        mine=[_summary(row, user, recipients_by_file[row.id]) for row in mine],
        shared=[_summary(row, owners[row.owner_id], []) for row in shared],
    )


def initiate_upload(
    db: Session,
    storage: Storage,
    user: User,
    body: InitiateRequest,
    settings: Settings,
) -> InitiateResponse:
    if body.ciphertext_size > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Files are limited to {settings.max_upload_bytes} ciphertext bytes.",
        )
    pending_count = db.scalar(
        select(func.count())
        .select_from(StoredFile)
        .where(StoredFile.owner_id == user.id, StoredFile.status == "pending")
    )
    if pending_count is not None and pending_count >= MAX_PENDING_UPLOADS:
        raise HTTPException(
            status_code=429,
            detail="Too many unfinished uploads. Complete one before starting another.",
        )
    file_id = uuid.uuid4()
    storage_key = f"files/{user.id}/{file_id}"
    try:
        upload_url = storage.presign_put(storage_key, settings.presign_ttl_seconds)
    except StorageError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    row = StoredFile(
        id=file_id,
        owner_id=user.id,
        filename=body.filename,
        content_type=body.content_type,
        plaintext_size=body.plaintext_size,
        ciphertext_size=body.ciphertext_size,
        storage_key=storage_key,
        status="pending",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return InitiateResponse(
        file_id=row.id,
        storage_key=row.storage_key,
        upload_url=upload_url,
        filename=row.filename,
        content_type=row.content_type,
        plaintext_size=row.plaintext_size,
        ciphertext_size=row.ciphertext_size,
    )


def _load_owner_file(db: Session, user: User, file_id: uuid.UUID) -> StoredFile:
    row = db.get(StoredFile, file_id)
    if row is None or row.owner_id != user.id:
        raise _not_found()
    return row


def _add_wraps(db: Session, row: StoredFile, wraps: list) -> None:
    seen: set[uuid.UUID] = set()
    for wrap in wraps:
        if wrap.recipient_id in seen:
            raise HTTPException(status_code=400, detail="A recipient is listed more than once.")
        seen.add(wrap.recipient_id)
        recipient = db.get(User, wrap.recipient_id)
        if recipient is None:
            raise HTTPException(status_code=400, detail="A wrap names an account that does not exist.")
        db.add(
            FileWrap(
                id=uuid.uuid4(),
                file_id=row.id,
                recipient_id=recipient.id,
                mlkem_ciphertext=wrap.mlkem_ciphertext,
                x25519_ephemeral_public=wrap.x25519_ephemeral_public,
                wrap_nonce=wrap.wrap_nonce,
                wrapped_key=wrap.wrapped_key,
            )
        )


def complete_upload(
    db: Session,
    storage: Storage,
    user: User,
    file_id: uuid.UUID,
    body: CompleteRequest,
    ttl: int,
) -> FileDetail:
    row = _load_owner_file(db, user, file_id)
    if row.status != "pending":
        raise HTTPException(status_code=409, detail="This upload is already finished.")
    if body.signer_public_key != user.mldsa_public_key:
        raise HTTPException(status_code=400, detail="Signer public key does not match this account.")
    if not any(wrap.recipient_id == user.id for wrap in body.wraps):
        raise HTTPException(
            status_code=400,
            detail="Include a wrapped key for yourself so you can open the file.",
        )
    try:
        size = storage.head_size(row.storage_key)
    except StorageError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    if size is None:
        raise HTTPException(
            status_code=400,
            detail="Ciphertext is not in storage yet. PUT the encrypted bytes to the upload URL first.",
        )
    if size != row.ciphertext_size:
        raise HTTPException(
            status_code=400,
            detail="Uploaded object size does not match the declared ciphertext size.",
        )
    row.ciphertext_sha256 = body.ciphertext_sha256
    row.iv = body.iv
    row.signature = body.signature
    row.signer_mldsa_public_key = body.signer_public_key
    row.status = "ready"
    _add_wraps(db, row, body.wraps)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="This upload conflicted with another change.") from None
    db.refresh(row)
    return file_detail(db, storage, user, row.id, ttl)


def _readable(db: Session, user: User, file_id: uuid.UUID) -> StoredFile:
    row = db.get(StoredFile, file_id)
    if row is None or row.status != "ready":
        raise _not_found()
    if row.owner_id == user.id:
        return row
    wrap = db.scalar(select(FileWrap).where(FileWrap.file_id == row.id, FileWrap.recipient_id == user.id))
    if wrap is None:
        raise _not_found()
    return row


def file_detail(db: Session, storage: Storage, user: User, file_id: uuid.UUID, ttl: int) -> FileDetail:
    row = _readable(db, user, file_id)
    owner = db.get(User, row.owner_id)
    if (
        owner is None
        or row.iv is None
        or row.signature is None
        or row.ciphertext_sha256 is None
        or row.signer_mldsa_public_key is None
    ):
        raise _not_found()
    wraps = list(db.scalars(select(FileWrap).where(FileWrap.file_id == row.id)).all())
    recipients = {
        person.id: person
        for person in db.scalars(select(User).where(User.id.in_([wrap.recipient_id for wrap in wraps]))).all()
    }
    try:
        download_url = storage.presign_get(row.storage_key, ttl)
    except StorageError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    ordered = sorted(wraps, key=lambda wrap: str(wrap.recipient_id))
    return FileDetail(
        id=row.id,
        filename=row.filename,
        content_type=row.content_type,
        plaintext_size=row.plaintext_size,
        ciphertext_size=row.ciphertext_size,
        ciphertext_sha256=b64e(row.ciphertext_sha256),
        iv=b64e(row.iv),
        signature=b64e(row.signature),
        created_at=row.created_at,
        owner_id=owner.id,
        owner_email=owner.email,
        owner_mldsa_public_key=b64e(owner.mldsa_public_key),
        signer_mldsa_public_key=b64e(row.signer_mldsa_public_key),
        download_url=download_url,
        wraps=[_wrap_response(wrap, recipients[wrap.recipient_id]) for wrap in ordered],
    )


def share_file(
    db: Session,
    storage: Storage,
    user: User,
    file_id: uuid.UUID,
    body: ShareRequest,
    ttl: int,
) -> FileDetail:
    row = _load_owner_file(db, user, file_id)
    if row.status != "ready":
        raise _not_found()
    recipient = find_user(db, str(body.recipient_email).lower())
    if recipient is None:
        raise HTTPException(status_code=404, detail="No account uses that email.")
    if recipient.id == user.id:
        raise HTTPException(status_code=400, detail="You already hold the owner copy of this file.")
    if body.wrap.recipient_id != recipient.id:
        raise HTTPException(status_code=400, detail="The wrapped key is not addressed to that account.")
    existing = db.scalar(
        select(FileWrap).where(FileWrap.file_id == row.id, FileWrap.recipient_id == recipient.id)
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="This file is already shared with that account.")
    # The signature is checked by recipients, not here. The server has no
    # post-quantum library; it only stores the new signature the browser produced
    # over the full wrap set. A bad signature shows up as "not verified" in the UI.
    row.signature = body.signature
    _add_wraps(db, row, [body.wrap])
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="This file is already shared with that account."
        ) from None
    return file_detail(db, storage, user, row.id, ttl)


def unshare_file(
    db: Session,
    storage: Storage,
    user: User,
    file_id: uuid.UUID,
    body: UnshareRequest,
    ttl: int,
) -> FileDetail:
    row = _load_owner_file(db, user, file_id)
    if row.status != "ready":
        raise _not_found()
    if body.recipient_id == user.id:
        raise HTTPException(status_code=400, detail="The owner's wrapped key can't be removed.")
    wrap = db.scalar(
        select(FileWrap).where(FileWrap.file_id == row.id, FileWrap.recipient_id == body.recipient_id)
    )
    if wrap is None:
        raise HTTPException(status_code=404, detail="That account does not have this file.")
    db.delete(wrap)
    row.signature = body.signature
    db.commit()
    return file_detail(db, storage, user, row.id, ttl)


def delete_file(db: Session, storage: Storage, user: User, file_id: uuid.UUID) -> None:
    row = _load_owner_file(db, user, file_id)
    try:
        storage.delete(row.storage_key)
    except StorageError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    db.delete(row)
    db.commit()
