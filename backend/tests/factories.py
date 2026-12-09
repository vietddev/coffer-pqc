from __future__ import annotations

from app.encoding import b64e
from app.sizes import (
    AES_GCM_NONCE,
    KDF_SALT_LEN,
    MLDSA65_PUBLIC_KEY,
    MLDSA65_SIGNATURE,
    MLKEM768_CIPHERTEXT,
    MLKEM768_PUBLIC_KEY,
    SHA256_LEN,
    WRAPPED_FILE_KEY,
    X25519_PUBLIC_KEY,
)

KDF = {
    "algorithm": "argon2id",
    "memory_kib": 19456,
    "iterations": 2,
    "parallelism": 1,
    "hash_length": 32,
}


def solid(length: int, fill: int) -> str:
    return b64e(bytes([fill]) * length)


def signup_payload(email: str, *, verifier_fill: int = 3, key_fill: int = 1) -> dict:
    return {
        "email": email,
        "auth_verifier": solid(32, verifier_fill),
        "kdf_salt": solid(KDF_SALT_LEN, 9),
        "kdf_params": dict(KDF),
        "encrypted_private_keys": solid(80, 4),
        "mlkem_public_key": solid(MLKEM768_PUBLIC_KEY, key_fill),
        "x25519_public_key": solid(X25519_PUBLIC_KEY, key_fill + 1),
        "mldsa_public_key": solid(MLDSA65_PUBLIC_KEY, key_fill + 2),
    }


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def register(client, email: str, **kwargs) -> dict:
    payload = signup_payload(email, **kwargs)
    response = client.post("/api/auth/signup", json=payload)
    assert response.status_code == 201, response.text
    body = response.json()
    return {"token": body["token"], "user": body["user"], "payload": payload}


def wrap_body(recipient_id: str, fill: int = 6) -> dict:
    return {
        "recipient_id": recipient_id,
        "mlkem_ciphertext": solid(MLKEM768_CIPHERTEXT, fill),
        "x25519_ephemeral_public": solid(X25519_PUBLIC_KEY, fill + 1),
        "wrap_nonce": solid(AES_GCM_NONCE, fill + 2),
        "wrapped_key": solid(WRAPPED_FILE_KEY, fill + 3),
    }


def complete_body(user: dict, wraps: list[dict]) -> dict:
    return {
        "ciphertext_sha256": solid(SHA256_LEN, 11),
        "iv": solid(AES_GCM_NONCE, 12),
        "signature": solid(MLDSA65_SIGNATURE, 13),
        "signer_public_key": user["mldsa_public_key"],
        "wraps": wraps,
    }


def upload_ready(client, token: str, user: dict, *, filename: str = "notes.txt", plaintext: int = 24):
    started = client.post(
        "/api/files/uploads",
        headers=bearer(token),
        json={
            "filename": filename,
            "content_type": "text/plain",
            "plaintext_size": plaintext,
            "ciphertext_size": plaintext + 16,
        },
    )
    assert started.status_code == 201, started.text
    initiated = started.json()
    client.app.state.storage.put(initiated["storage_key"], b"x" * initiated["ciphertext_size"])
    finished = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(token),
        json=complete_body(user, [wrap_body(user["id"])]),
    )
    assert finished.status_code == 200, finished.text
    return initiated, finished.json()
