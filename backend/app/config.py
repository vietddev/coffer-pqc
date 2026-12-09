from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def normalize_database_url(url: str) -> str:
    """Accept postgres:// and postgresql:// and drive them with psycopg 3."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url.startswith("postgresql://") and not url.startswith("postgresql+psycopg://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        extra="ignore",
    )

    env: str = "development"
    database_url: str
    jwt_secret: str = Field(min_length=32)
    jwt_ttl_seconds: int = 43_200
    bcrypt_rounds: int = 12

    storage_backend: str = "s3"
    s3_endpoint_url: str = "http://127.0.0.1:9000"
    s3_region: str = "us-east-1"
    s3_bucket: str = "coffer"
    s3_access_key_id: str = "minio"
    s3_secret_access_key: str = "minioadmin"
    s3_addressing_style: str = "path"
    presign_ttl_seconds: int = 900
    ensure_bucket: bool | None = None

    max_upload_bytes: int = 52_428_800
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def sqlalchemy_url(self) -> str:
        return normalize_database_url(self.database_url)

    @property
    def uses_pooler(self) -> bool:
        """Neon PgBouncer endpoints put -pooler in the hostname."""
        lowered = self.database_url.lower()
        return "-pooler" in lowered or "pooler." in lowered

    @property
    def should_ensure_bucket(self) -> bool:
        if self.ensure_bucket is not None:
            return self.ensure_bucket
        return self.env != "production"


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    if settings.env == "production" and (
        "change-me" in settings.jwt_secret or settings.jwt_secret.startswith("test-")
    ):
        raise RuntimeError("Refusing to start with a placeholder JWT_SECRET in production")
    if settings.storage_backend not in {"s3", "memory"}:
        raise RuntimeError("STORAGE_BACKEND must be 's3' or 'memory'")
    return settings
