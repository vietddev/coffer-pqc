from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.routers import auth, files, users
from app.security import dummy_password_hash
from app.sizes import MAX_REQUEST_BYTES
from app.storage import S3Storage, build_storage

logger = logging.getLogger("coffer")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    # Warm the unknown-user bcrypt hash so the first failed login is not slower.
    dummy_password_hash(settings.bcrypt_rounds)
    storage = build_storage(settings)
    if settings.should_ensure_bucket and isinstance(storage, S3Storage):
        storage.ensure_bucket(settings.cors_origin_list)
    app.state.storage = storage
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Coffer",
        version="0.1.0",
        summary="Ciphertext metadata for browser-sealed file sharing.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        raw_length = request.headers.get("content-length")
        if raw_length is not None:
            try:
                length = int(raw_length)
            except ValueError:
                length = 0
            if length > MAX_REQUEST_BYTES:
                return JSONResponse(
                    {"detail": "Request body is too large."},
                    status_code=413,
                )
        return await call_next(request)

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "coffer"}

    app.include_router(auth.router, prefix="/api")
    app.include_router(users.router, prefix="/api")
    app.include_router(files.router, prefix="/api")

    @app.exception_handler(Exception)
    async def unhandled(_request: Request, exc: Exception):
        if isinstance(exc, HTTPException):
            raise exc
        logger.exception("Unhandled error")
        return JSONResponse({"detail": "Something went wrong."}, status_code=500)

    return app


app = create_app()
