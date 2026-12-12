"""TrustVault FastAPI application entry point."""

from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, get_settings
from app.dependencies import RedirectToLogin, templates
from app.routers import audit, auth, documents, health, pages, shares
from app.security.headers import SecurityHeadersMiddleware

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "0 B"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


def _format_datetime(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.strftime("%Y-%m-%d %H:%M UTC")


def _short_uuid(value: UUID | str | None) -> str:
    if value is None:
        return "-"
    text = str(value)
    return text[:8] + "..." if len(text) > 8 else text


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the TrustVault FastAPI application."""
    cfg = custom_settings or get_settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        cfg.validate_runtime_security()
        cfg.storage_root.mkdir(parents=True, exist_ok=True)
        yield

    application = FastAPI(
        title=cfg.app_name,
        description="TrustVault - Secure Document Sharing & Audit System",
        version="1.0.0",
        docs_url=None if cfg.is_production else "/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    templates.env.filters["format_bytes"] = _format_bytes
    templates.env.filters["format_datetime"] = _format_datetime
    templates.env.filters["short_uuid"] = _short_uuid

    application.add_middleware(SecurityHeadersMiddleware, settings=cfg)

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.exception_handler(RedirectToLogin)
    async def redirect_to_login_handler(_request: Request, _exc: RedirectToLogin):
        return RedirectResponse(url="/login", status_code=303)

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        accepts_html = "text/html" in request.headers.get("accept", "")
        is_api = request.url.path.startswith("/api")
        if accepts_html and not is_api:
            return templates.TemplateResponse(
                request=request,
                name="error.html",
                context={
                    "status_code": exc.status_code,
                    "detail": exc.detail,
                },
                status_code=exc.status_code,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
        )

    application.include_router(health.router)
    application.include_router(pages.router)
    application.include_router(auth.router)
    application.include_router(documents.router)
    application.include_router(shares.router)
    application.include_router(audit.router)

    return application


app = create_app()
