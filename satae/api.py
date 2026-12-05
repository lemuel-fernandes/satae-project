"""FastAPI service for SATAE.

Run with:
    uvicorn api:app --reload
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from satae import __version__
from satae.analysis import analyze_behavior, analyze_file
from satae.config import ALLOWED_FILE_EXTENSIONS, SETTINGS
from satae.reporting.render import render_html, render_markdown, render_pdf, report_filename
from satae.storage import AnalysisStore

app = FastAPI(
    title="SATAE API",
    version=__version__,
    description=(
        "Static file triage and behavioral automation detection. "
        "Uploaded files are inspected, never executed."
    ),
)


def _origins() -> list[str]:
    raw = os.getenv("SATAE_CORS_ORIGINS", "")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


if _origins():
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_origins(),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["*"],
    )


def require_api_key(x_api_key: str | None = Header(default=None, alias="x-api-key")) -> None:
    if SETTINGS.api_key and x_api_key != SETTINGS.api_key:
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")


def _store() -> AnalysisStore:
    return AnalysisStore()


class BehaviorRequest(BaseModel):
    points: list[list[float]] = Field(..., min_length=3)
    context: Literal["website", "user"] = "website"
    source: str = "api submission"
    use_ai: bool = False


@app.get("/")
def root() -> dict:
    return {
        "name": "SATAE",
        "version": __version__,
        "docs": "/docs",
        "static_only": True,
    }


@app.get("/health")
def health() -> dict:
    from satae.ml.registry import load_metrics

    try:
        metrics = load_metrics()
        model_status = {
            "pe": metrics["pe"]["version"],
            "mouse": metrics["mouse"]["version"],
        }
    except Exception:  # noqa: BLE001 - health should never crash
        model_status = {"pe": "unavailable", "mouse": "unavailable"}
    return {
        "status": "ok",
        "version": __version__,
        "models": model_status,
        "virustotal_configured": SETTINGS.virustotal_configured,
        "ai_configured": SETTINGS.ai_configured,
    }


@app.post("/v1/files/analyze", dependencies=[Depends(require_api_key)])
async def analyze_upload(
    file: UploadFile = File(...),
    context: Literal["home", "it", "analyst"] = Form("home"),
    use_intel: bool = Form(True),
    use_ai: bool = Form(False),
) -> JSONResponse:
    data = await file.read()
    if len(data) > SETTINGS.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {SETTINGS.max_upload_mb} MB limit.",
        )
    suffix = Path(file.filename or "upload.bin").suffix.lower()
    if suffix not in ALLOWED_FILE_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported extension {suffix or '(none)'}.",
        )

    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as handle:
            handle.write(data)
            temporary_path = handle.name
        result = analyze_file(
            temporary_path,
            file_name=file.filename or "upload.bin",
            context=context,
            use_intel=use_intel and SETTINGS.virustotal_configured,
            use_ai=use_ai and SETTINGS.ai_configured,
        )
        _store().save(result)
    finally:
        if temporary_path:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
    return JSONResponse(result.to_dict())


@app.post("/v1/behavior/analyze", dependencies=[Depends(require_api_key)])
def analyze_points(payload: BehaviorRequest) -> JSONResponse:
    points = []
    for item in payload.points:
        if len(item) < 3:
            raise HTTPException(
                status_code=422,
                detail="Each point must contain at least [x, y, timestamp].",
            )
        points.append([float(item[0]), float(item[1]), float(item[2])])
    result = analyze_behavior(
        points,
        source=payload.source,
        context=payload.context,
        use_ai=payload.use_ai and SETTINGS.ai_configured,
    )
    _store().save(result)
    return JSONResponse(result.to_dict())


@app.get("/v1/analyses", dependencies=[Depends(require_api_key)])
def list_analyses(
    limit: int = Query(50, ge=1, le=500),
    kind: str | None = None,
    verdict: str | None = None,
) -> dict:
    results = _store().list(limit=limit, kind=kind, verdict=verdict)
    return {"count": len(results), "items": [result.to_dict() for result in results]}


@app.get("/v1/analyses/{analysis_id}", dependencies=[Depends(require_api_key)])
def get_analysis(analysis_id: str) -> dict:
    result = _store().get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return result.to_dict()


@app.get("/v1/analyses/{analysis_id}/report", dependencies=[Depends(require_api_key)])
def get_report(
    analysis_id: str,
    format: Literal["md", "html", "pdf"] = Query("md"),
) -> Response:
    result = _store().get(analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    if format == "md":
        body = render_markdown(result).encode("utf-8")
        media = "text/markdown; charset=utf-8"
    elif format == "html":
        body = render_html(result).encode("utf-8")
        media = "text/html; charset=utf-8"
    else:
        body = render_pdf(result)
        media = "application/pdf"
    filename = report_filename(result, format)
    return Response(
        content=body,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.delete("/v1/analyses/{analysis_id}", dependencies=[Depends(require_api_key)])
def delete_analysis(analysis_id: str) -> dict:
    if not _store().delete(analysis_id):
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return {"deleted": analysis_id}


@app.get("/v1/stats", dependencies=[Depends(require_api_key)])
def stats() -> dict:
    return _store().stats()
