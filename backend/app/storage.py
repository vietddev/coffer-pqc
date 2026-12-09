from __future__ import annotations

import logging
from typing import Protocol

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

from app.config import Settings

logger = logging.getLogger("coffer.storage")


class Storage(Protocol):
    def presign_put(self, key: str, expires: int) -> str: ...

    def presign_get(self, key: str, expires: int) -> str: ...

    def head_size(self, key: str) -> int | None: ...

    def delete(self, key: str) -> None: ...


class StorageError(Exception):
    pass


class MemoryStorage:
    """In-process stand-in used by the API tests. URLs are not fetchable."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def presign_put(self, key: str, expires: int) -> str:
        return f"memory://put/{key}?expires={expires}"

    def presign_get(self, key: str, expires: int) -> str:
        return f"memory://get/{key}?expires={expires}"

    def head_size(self, key: str) -> int | None:
        body = self.objects.get(key)
        if body is None:
            return None
        return len(body)

    def delete(self, key: str) -> None:
        self.objects.pop(key, None)

    def put(self, key: str, body: bytes) -> None:
        self.objects[key] = body


class S3Storage:
    def __init__(self, settings: Settings) -> None:
        self.bucket = settings.s3_bucket
        self.client = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint_url,
            region_name=settings.s3_region,
            aws_access_key_id=settings.s3_access_key_id,
            aws_secret_access_key=settings.s3_secret_access_key,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": settings.s3_addressing_style},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def presign_put(self, key: str, expires: int) -> str:
        try:
            return self.client.generate_presigned_url(
                "put_object",
                Params={"Bucket": self.bucket, "Key": key},
                ExpiresIn=expires,
            )
        except ClientError as exc:
            raise StorageError("Could not prepare the upload URL") from exc

    def presign_get(self, key: str, expires: int) -> str:
        try:
            return self.client.generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": key},
                ExpiresIn=expires,
            )
        except ClientError as exc:
            raise StorageError("Could not prepare the download URL") from exc

    def head_size(self, key: str) -> int | None:
        try:
            response = self.client.head_object(Bucket=self.bucket, Key=key)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code in {"404", "NoSuchKey", "NotFound"} or status == 404:
                return None
            raise StorageError("Could not inspect the uploaded object") from exc
        return int(response["ContentLength"])

    def delete(self, key: str) -> None:
        try:
            self.client.delete_object(Bucket=self.bucket, Key=key)
        except ClientError as exc:
            raise StorageError("Could not delete the stored ciphertext") from exc

    def ensure_bucket(self, origins: list[str]) -> None:
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except ClientError:
            self.client.create_bucket(Bucket=self.bucket)
        if not origins:
            return
        try:
            self.client.put_bucket_cors(
                Bucket=self.bucket,
                CORSConfiguration={
                    "CORSRules": [
                        {
                            "AllowedOrigins": origins,
                            "AllowedMethods": ["GET", "PUT", "HEAD"],
                            "AllowedHeaders": ["*"],
                            "ExposeHeaders": ["ETag", "Content-Length"],
                            "MaxAgeSeconds": 3000,
                        }
                    ]
                },
            )
        except ClientError:
            logger.warning("Bucket %s exists but CORS was not updated", self.bucket)


def build_storage(settings: Settings) -> Storage:
    if settings.storage_backend == "memory":
        return MemoryStorage()
    return S3Storage(settings)
