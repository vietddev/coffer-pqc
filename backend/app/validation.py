from __future__ import annotations

import re
from typing import Annotated

from pydantic import BeforeValidator

from app.encoding import b64d
from app.sizes import (
    AES_GCM_NONCE,
    AUTH_VERIFIER_LEN,
    KDF_SALT_LEN,
    MAX_ENCRYPTED_PRIVATE_KEYS,
    MIN_ENCRYPTED_PRIVATE_KEYS,
    MLDSA65_PUBLIC_KEY,
    MLDSA65_SIGNATURE,
    MLKEM768_CIPHERTEXT,
    MLKEM768_PUBLIC_KEY,
    SHA256_LEN,
    WRAPPED_FILE_KEY,
    X25519_PUBLIC_KEY,
)

_CONTENT_TYPE = re.compile(r"[\w.+-]+/[\w.+-]+")


def clean_filename(value: str) -> str:
    base = value.replace("\\", "/").split("/")[-1].strip().replace("\x00", "")
    if base in {"", ".", ".."} or any(ord(char) < 32 for char in base):
        raise ValueError("Invalid filename")
    if len(base) > 200:
        raise ValueError("Filename is too long")
    return base


def clean_content_type(value: str) -> str:
    base = value.split(";", 1)[0].strip().lower()
    if not _CONTENT_TYPE.fullmatch(base) or len(base) > 200:
        raise ValueError("Invalid content type")
    return base


def _decode_exact(length: int):
    def parse(value: object) -> bytes:
        if not isinstance(value, str):
            raise ValueError("must be a base64url string")
        raw = b64d(value)
        if len(raw) != length:
            raise ValueError(f"must decode to {length} bytes")
        return raw

    return parse


def _decode_bounded(minimum: int, maximum: int):
    def parse(value: object) -> bytes:
        if not isinstance(value, str):
            raise ValueError("must be a base64url string")
        raw = b64d(value)
        if not minimum <= len(raw) <= maximum:
            raise ValueError(f"must decode to between {minimum} and {maximum} bytes")
        return raw

    return parse


AuthVerifierBytes = Annotated[bytes, BeforeValidator(_decode_exact(AUTH_VERIFIER_LEN))]
KdfSaltBytes = Annotated[bytes, BeforeValidator(_decode_exact(KDF_SALT_LEN))]
EncryptedPrivateKeysBytes = Annotated[
    bytes, BeforeValidator(_decode_bounded(MIN_ENCRYPTED_PRIVATE_KEYS, MAX_ENCRYPTED_PRIVATE_KEYS))
]
MlkemPublicBytes = Annotated[bytes, BeforeValidator(_decode_exact(MLKEM768_PUBLIC_KEY))]
MlkemCiphertextBytes = Annotated[bytes, BeforeValidator(_decode_exact(MLKEM768_CIPHERTEXT))]
X25519PublicBytes = Annotated[bytes, BeforeValidator(_decode_exact(X25519_PUBLIC_KEY))]
MldsaPublicBytes = Annotated[bytes, BeforeValidator(_decode_exact(MLDSA65_PUBLIC_KEY))]
MldsaSignatureBytes = Annotated[bytes, BeforeValidator(_decode_exact(MLDSA65_SIGNATURE))]
Sha256Bytes = Annotated[bytes, BeforeValidator(_decode_exact(SHA256_LEN))]
NonceBytes = Annotated[bytes, BeforeValidator(_decode_exact(AES_GCM_NONCE))]
WrappedKeyBytes = Annotated[bytes, BeforeValidator(_decode_exact(WRAPPED_FILE_KEY))]
