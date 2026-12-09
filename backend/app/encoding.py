from __future__ import annotations

import base64


def b64e(data: bytes) -> str:
    """Unpadded base64url, the only byte encoding used in the JSON API."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(value: str) -> bytes:
    if not isinstance(value, str) or value == "" or any(ch.isspace() for ch in value):
        raise ValueError("expected a base64url string")
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except Exception as exc:
        raise ValueError("expected a base64url string") from exc
