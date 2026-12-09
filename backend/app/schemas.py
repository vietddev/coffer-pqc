from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator

from app.sizes import GCM_TAG_LEN
from app.validation import (
    AuthVerifierBytes,
    EncryptedPrivateKeysBytes,
    KdfSaltBytes,
    MldsaPublicBytes,
    MldsaSignatureBytes,
    MlkemCiphertextBytes,
    MlkemPublicBytes,
    NonceBytes,
    Sha256Bytes,
    WrappedKeyBytes,
    X25519PublicBytes,
    clean_content_type,
    clean_filename,
)


class KdfParams(BaseModel):
    algorithm: str
    memory_kib: int = Field(ge=19456, le=1_048_576)
    iterations: int = Field(ge=2, le=10)
    parallelism: int = Field(ge=1, le=4)
    hash_length: int

    @field_validator("algorithm")
    @classmethod
    def _algorithm(cls, value: str) -> str:
        if value != "argon2id":
            raise ValueError("algorithm must be argon2id")
        return value

    @field_validator("hash_length")
    @classmethod
    def _hash_length(cls, value: int) -> int:
        if value != 32:
            raise ValueError("hash_length must be 32")
        return value


class SignupRequest(BaseModel):
    email: EmailStr
    auth_verifier: AuthVerifierBytes
    kdf_salt: KdfSaltBytes
    kdf_params: KdfParams
    encrypted_private_keys: EncryptedPrivateKeysBytes
    mlkem_public_key: MlkemPublicBytes
    x25519_public_key: X25519PublicBytes
    mldsa_public_key: MldsaPublicBytes

    @field_validator("email", mode="before")
    @classmethod
    def _email(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class LoginRequest(BaseModel):
    email: EmailStr
    auth_verifier: AuthVerifierBytes

    @field_validator("email", mode="before")
    @classmethod
    def _email(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class AccountResponse(BaseModel):
    id: uuid.UUID
    email: str
    kdf_salt: str
    kdf_params: KdfParams
    encrypted_private_keys: str
    mlkem_public_key: str
    x25519_public_key: str
    mldsa_public_key: str


class AuthResponse(BaseModel):
    token: str
    user: AccountResponse


class KdfResponse(BaseModel):
    kdf_salt: str
    kdf_params: KdfParams


class PublicUser(BaseModel):
    id: uuid.UUID
    email: str
    mlkem_public_key: str
    x25519_public_key: str
    mldsa_public_key: str


class InitiateRequest(BaseModel):
    filename: str
    content_type: str
    plaintext_size: int = Field(ge=1)
    ciphertext_size: int = Field(ge=1)

    @field_validator("filename")
    @classmethod
    def _filename(cls, value: str) -> str:
        return clean_filename(value)

    @field_validator("content_type")
    @classmethod
    def _content_type(cls, value: str) -> str:
        return clean_content_type(value)

    @model_validator(mode="after")
    def _ciphertext_is_gcm(self) -> InitiateRequest:
        if self.ciphertext_size != self.plaintext_size + GCM_TAG_LEN:
            raise ValueError("ciphertext_size must be exactly plaintext_size + 16")
        return self


class InitiateResponse(BaseModel):
    file_id: uuid.UUID
    storage_key: str
    upload_url: str
    filename: str
    content_type: str
    plaintext_size: int
    ciphertext_size: int


class WrapInput(BaseModel):
    recipient_id: uuid.UUID
    mlkem_ciphertext: MlkemCiphertextBytes
    x25519_ephemeral_public: X25519PublicBytes
    wrap_nonce: NonceBytes
    wrapped_key: WrappedKeyBytes


class CompleteRequest(BaseModel):
    ciphertext_sha256: Sha256Bytes
    iv: NonceBytes
    signature: MldsaSignatureBytes
    signer_public_key: MldsaPublicBytes
    wraps: list[WrapInput] = Field(min_length=1, max_length=50)


class ShareRequest(BaseModel):
    recipient_email: EmailStr
    wrap: WrapInput
    signature: MldsaSignatureBytes

    @field_validator("recipient_email", mode="before")
    @classmethod
    def _email(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class UnshareRequest(BaseModel):
    recipient_id: uuid.UUID
    signature: MldsaSignatureBytes


class WrapResponse(BaseModel):
    recipient_id: uuid.UUID
    recipient_email: str
    mlkem_ciphertext: str
    x25519_ephemeral_public: str
    wrap_nonce: str
    wrapped_key: str


class RecipientBrief(BaseModel):
    id: uuid.UUID
    email: str


class FileSummary(BaseModel):
    id: uuid.UUID
    filename: str
    content_type: str
    plaintext_size: int
    ciphertext_size: int
    created_at: datetime
    owner_id: uuid.UUID
    owner_email: str
    owner_mldsa_public_key: str
    recipients: list[RecipientBrief]


class FileListResponse(BaseModel):
    mine: list[FileSummary]
    shared: list[FileSummary]


class FileDetail(BaseModel):
    id: uuid.UUID
    filename: str
    content_type: str
    plaintext_size: int
    ciphertext_size: int
    ciphertext_sha256: str
    iv: str
    signature: str
    created_at: datetime
    owner_id: uuid.UUID
    owner_email: str
    owner_mldsa_public_key: str
    signer_mldsa_public_key: str
    download_url: str
    wraps: list[WrapResponse]
