"""VeriFlow Pro — Main FastAPI application, API routes, SSE streaming, and dashboard serving."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from core.config import Settings, get_settings
from core.database import DatabaseManager, get_db_manager
from core.exceptions import AuthorizationRequiredError, SecurityValidationError
from core.logging_config import configure_logging
from core.security import (
    SlidingWindowRateLimiter,
    sanitize_auth_config,
    sanitize_filename,
    validate_target_url,
)
from models.schemas import (
    ArtifactSummary,
    AuditComparison,
    AuditCreateRequest,
    AuditDetail,
    AuditSummary,
)
from services.audit_repository import AuditRepository
from services.orchestrator import AuditOrchestrator
from services.sse_manager import SSEManager

BASE_DIR = Path(__file__).resolve().parent


def create_app(
    *,
    settings: Optional[Settings] = None,
    db_manager: Optional[DatabaseManager] = None,
) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    db = db_manager or get_db_manager()
    repository = AuditRepository(db)
    sse_manager = SSEManager(repository)
    orchestrator = AuditOrchestrator(repository=repository, sse_manager=sse_manager, settings=settings)
    rate_limiter = SlidingWindowRateLimiter(
        max_requests=cfg.audit_rate_limit_per_minute, window_seconds=60
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        cfg.generated_dir.mkdir(parents=True, exist_ok=True)
        await db.create_tables()
        yield
        await db.dispose()

    app = FastAPI(
        title="VeriFlow Pro — Autonomous Multi-Agent API QA & Self-Healing Platform",
        version=cfg.app_version,
        description=(
            "Autonomous API QA, security auditing, deterministic risk scoring, "
            "and advisory FastAPI patch generation."
        ),
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.db = db
    app.state.repository = repository
    app.state.sse_manager = sse_manager
    app.state.orchestrator = orchestrator
    app.state.rate_limiter = rate_limiter

    static_dir = BASE_DIR / "static"
    templates_dir = BASE_DIR / "templates"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    templates = Jinja2Templates(directory=str(templates_dir))

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard(request: Request):
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "app_name": cfg.app_name,
                "app_version": cfg.app_version,
                "demo_mode": cfg.demo_mode,
            },
        )

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.get("/health")
    async def health_check():
        db_ok = await db.health_check()
        live_cfg = get_settings() if not cfg.has_gemini_key else cfg
        return {
            "status": "healthy" if db_ok else "degraded",
            "service": live_cfg.app_name,
            "version": live_cfg.app_version,
            "database": "connected" if db_ok else "error",
            "gemini_configured": live_cfg.has_gemini_key,
            "gemini_model": live_cfg.gemini_model,
            "demo_mode": live_cfg.demo_mode,
            "active_audits": orchestrator.active_audit_count(),
        }

    @app.get("/api/demo/config")
    async def get_demo_config():
        if not cfg.demo_mode:
            return {"enabled": False}
        return {
            "enabled": True,
            "target_name": "VeriFlow Demo Vulnerable API",
            "base_url": cfg.demo_target_url,
            "openapi_url": cfg.resolved_demo_openapi_url,
            "patched_target_name": "VeriFlow Demo Patched API",
            "patched_base_url": cfg.resolved_demo_patched_url,
            "patched_openapi_url": cfg.resolved_demo_patched_openapi_url,
            "warning": (
                "Target is an intentionally vulnerable local/isolated demonstration API containing "
                "synthetic bugs (500 division-by-zero, schema drift, and fake secret sk_test_DEMO_ONLY_123456)."
            ),
        }

    @app.post("/api/audits", response_model=AuditSummary, status_code=status.HTTP_201_CREATED)
    async def create_audit(payload: AuditCreateRequest, request: Request):
        if not payload.authorization_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit target authorization confirmation is required before running an audit.",
            )

        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = await rate_limiter.check(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Audit creation rate limit exceeded. Please wait {retry_after}s before launching another audit.",
                headers={"Retry-After": str(retry_after)},
            )

        if orchestrator.active_audit_count() >= cfg.max_concurrent_audits:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Maximum concurrent audits ({cfg.max_concurrent_audits}) reached. Please wait.",
            )

        allow_demo = bool(payload.use_demo_target and cfg.demo_mode)
        if payload.use_demo_target and not cfg.demo_mode:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Demo mode is disabled in this environment.",
            )

        def _normalize_input_url(raw: str) -> str:
            cleaned = (raw or "").strip()
            if cleaned and "://" not in cleaned:
                lower = cleaned.lower()
                scheme = "http://" if lower.startswith(("127.0.0.1", "localhost")) else "https://"
                cleaned = scheme + cleaned
            return cleaned

        raw_base = _normalize_input_url(payload.base_url)
        raw_openapi = _normalize_input_url(payload.openapi_url or "") or f"{raw_base.rstrip('/')}/openapi.json"

        try:
            normalized_base, _ = validate_target_url(raw_base, settings=cfg, allow_demo_origin=allow_demo)
            normalized_openapi, _ = validate_target_url(raw_openapi, settings=cfg, allow_demo_origin=allow_demo)
        except AuthorizationRequiredError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except SecurityValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        parsed_base = urlparse(normalized_base)
        target_name = (payload.target_name or "").strip() or (parsed_base.netloc or "Target API")
        redacted_auth = sanitize_auth_config(payload.auth_config)

        summary = await repository.create_audit(
            target_name=target_name,
            base_url=normalized_base.rstrip("/"),
            openapi_url=normalized_openapi,
            auth_config_redacted=redacted_auth,
            authorization_confirmed=payload.authorization_confirmed,
            use_demo_target=allow_demo,
        )

        orchestrator.start_audit_background(
            audit_id=summary.id,
            target_name=summary.target_name,
            base_url=summary.base_url,
            openapi_url=summary.openapi_url,
            auth_config=payload.auth_config,
            allow_demo_origin=allow_demo,
        )
        return summary

    @app.get("/api/audits", response_model=List[AuditSummary])
    async def list_audits(limit: int = Query(default=50, ge=1, le=200)):
        return await repository.list_audits(limit=limit)

    @app.get("/api/audits/{audit_id}", response_model=AuditDetail)
    async def get_audit(audit_id: str):
        detail = await repository.get_audit_detail(audit_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
        return detail

    @app.post("/api/audits/{audit_id}/cancel")
    async def cancel_audit(audit_id: str):
        detail = await repository.get_audit_detail(audit_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
        cancelled = await orchestrator.cancel_audit(audit_id)
        return {"audit_id": audit_id, "cancelled": cancelled}

    @app.get("/api/audits/{audit_id}/compare/{other_audit_id}", response_model=AuditComparison)
    async def compare_audits(audit_id: str, other_audit_id: str):
        comparison = await repository.compare_audits(audit_id, other_audit_id)
        if comparison is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or both audits were not found for comparison.",
            )
        return comparison

    @app.get("/api/audits/{audit_id}/events")
    async def stream_audit_events(
        audit_id: str,
        request: Request,
        last_event_id_query: int = Query(default=0, alias="last_event_id", ge=0),
        last_event_id_header: Optional[str] = Header(default=None, alias="Last-Event-ID"),
    ):
        detail = await repository.get_audit_detail(audit_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")

        resume_id = last_event_id_query
        if last_event_id_header and last_event_id_header.isdigit():
            resume_id = max(resume_id, int(last_event_id_header))

        return StreamingResponse(
            sse_manager.subscribe(
                audit_id,
                last_event_id=resume_id,
                is_disconnected=request.is_disconnected,
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/audits/{audit_id}/artifacts", response_model=List[ArtifactSummary])
    async def list_audit_artifacts(audit_id: str):
        detail = await repository.get_audit_detail(audit_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
        return await repository.list_artifacts(audit_id)

    @app.get("/api/audits/{audit_id}/artifacts/{artifact_id}")
    async def download_artifact(audit_id: str, artifact_id: str):
        record = await repository.get_artifact(audit_id, artifact_id)
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact not found.")

        safe_dir = (cfg.generated_dir / sanitize_filename(audit_id)).resolve()
        file_path = Path(record.file_path).resolve()
        if safe_dir not in file_path.parents or not file_path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Artifact file unavailable.")

        safe_download_name = sanitize_filename(record.filename)
        return FileResponse(
            path=str(file_path),
            media_type=record.content_type,
            filename=safe_download_name,
        )

    return app


app = create_app()
