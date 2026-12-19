from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import BUNDLE_DIR, get_settings, reload_settings, write_env_updates
from .csv_audit import audit_domains_against_breaches
from .erasure import build_erasure_draft, list_service_directory, make_mailto_url
from .models import (
    ErasureDraftRequest,
    ErasureStatusUpdate,
    IdentifierType,
    ScanRequest,
    SettingsUpdate,
    utc_now_iso,
)
from .modules.cli_utils import resolve_binary
from .normalize import detect_identifier_type, normalize_target
from .orchestrator import ScanOrchestrator
from .reporting import export_csv, export_html_report, export_json
from .storage import Storage

FRONTEND_DIR = BUNDLE_DIR / "frontend"

app = FastAPI(
    title="TraceLens OSINT Workbench",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url=None,
)

storage = Storage()
orchestrator = ScanOrchestrator(storage)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if not request.url.path.startswith("/api/docs"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "media-src 'self'; "
            "img-src 'self' data: https://www.gravatar.com https://*.gravatar.com https://avatars.githubusercontent.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
    return response


class DetectRequest(BaseModel):
    value: str
    phone_region: Optional[str] = None


@app.get("/api/health")
async def health():
    s = get_settings()
    return {
        "status": "ok",
        "app": s.app_name,
        "version": "2.0.0",
        "pricing_model": "100% Free — No paid APIs",
        "email_modules": len(orchestrator.list_modules(IdentifierType.EMAIL)),
        "phone_modules": len(orchestrator.list_modules(IdentifierType.PHONE)),
        "cache_entries": storage.cache_count(),
        "erasure_requests": len(storage.list_erasure_requests(limit=500)),
    }


@app.get("/api/tools")
async def list_cli_tools():
    specs = [
        ("holehe", "Email registration checker (115+ sites)", "pip install holehe"),
        ("ignorant", "Phone presence checker (Amazon/Instagram/Snapchat)", "pip install ignorant"),
        ("socialscan", "Email/username availability checker", "pip install socialscan"),
        ("sherlock", "Social username hunter (opt-in email prefix pivot)", "pip install sherlock-project"),
        ("whois", "System WHOIS domain lookup CLI", "Built-in on macOS/Linux (apt install whois)"),
        ("openssl", "TLS certificate & OCSP status CLI", "Built-in on macOS/Linux (apt install openssl)"),
        ("dig", "DNS lookup utility (Python dnspython used directly)", "Built-in on macOS/Linux (apt install dnsutils)"),
        ("phoneinfoga", "Optional Go phone OSINT scanner binary", "Standalone binary from sundowndev/phoneinfoga"),
    ]
    tools = []
    for name, purpose, install_hint in specs:
        path = resolve_binary(name)
        tools.append(
            {
                "name": name,
                "purpose": purpose,
                "installed": bool(path),
                "path": path,
                "install_hint": install_hint,
            }
        )
    return {"tools": tools}


@app.get("/api/modules")
async def list_modules(target_type: Optional[IdentifierType] = Query(default=None)):
    return {
        "modules": [m.model_dump(mode="json") for m in orchestrator.list_modules(target_type)]
    }


@app.post("/api/detect")
async def detect(payload: DetectRequest):
    raw = (payload.value or "").strip()
    detected = detect_identifier_type(raw)
    if not raw or detected is None:
        return {"detected": None, "valid": False, "hint": "Enter an email or phone number."}
    region = payload.phone_region or get_settings().default_phone_region
    try:
        norm = normalize_target(raw, detected, default_phone_region=region)
        return {
            "detected": norm.target_type.value,
            "valid": True,
            "normalized": norm.normalized,
            "details": {
                "provider": norm.details.get("provider"),
                "region_code": norm.details.get("region_code"),
                "is_valid": norm.details.get("is_valid", True),
                "alias_note": norm.details.get("alias_note"),
            },
        }
    except ValueError as exc:
        return {"detected": detected.value, "valid": False, "hint": str(exc)}


@app.post("/api/scans")
async def create_scan(req: ScanRequest):
    if not req.authorized_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Please confirm authorization before launching an OSINT lookup.",
        )

    settings = get_settings()
    region = req.phone_region or settings.default_phone_region
    try:
        target = normalize_target(req.target, req.target_type, default_phone_region=region)
        scan = orchestrator.start_scan(
            target=target,
            enabled_modules=req.enabled_modules,
            use_cache=req.use_cache,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return scan.model_dump(mode="json")


@app.get("/api/scans")
async def list_scans(q: str = Query(default=""), limit: int = Query(default=100, ge=1, le=500)):
    items = storage.list_scans(query=q, limit=limit)
    return {"scans": [s.model_dump(mode="json") for s in items]}


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan.model_dump(mode="json")


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str):
    ok = orchestrator.cancel_scan(scan_id)
    return {"cancelled": ok}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str):
    deleted = storage.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True}


@app.delete("/api/scans")
async def clear_scans():
    count = storage.clear_scans()
    return {"deleted_count": count}


@app.get("/api/scans/{scan_id}/stream")
async def stream_scan(scan_id: str, request: Request):
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    async def event_gen():
        # If scan already completed, replay completed event immediately
        current = storage.get_scan(scan_id)
        if current and current.status in ("completed", "cancelled", "failed") and not orchestrator.is_running(scan_id):
            data = json.dumps({"scan": current.model_dump(mode="json")})
            yield f"event: scan_completed\ndata: {data}\n\n"
            return

        queue = orchestrator.subscribe(scan_id)
        try:
            # Send initial snapshot so reconnecting clients see current state
            if current:
                init_data = json.dumps({"scan_id": scan_id, "status": current.status})
                yield f"event: snapshot\ndata: {init_data}\n\n"

            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=15.0)
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
                    continue

                ev_name = item["event"]
                ev_data = json.dumps(item["data"], ensure_ascii=False)
                yield f"event: {ev_name}\ndata: {ev_data}\n\n"
                if ev_name in ("scan_completed", "scan_failed"):
                    break
        finally:
            orchestrator.unsubscribe(scan_id, queue)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/scans/{scan_id}/export")
async def export_scan(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|csv|html)$"),
    inline: bool = Query(default=False),
):
    scan = storage.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    short_id = scan.id[:8]
    if format == "json":
        content = export_json(scan)
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="tracelens-{short_id}.json"'},
        )
    if format == "csv":
        content = export_csv(scan)
        return Response(
            content=content,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="tracelens-{short_id}.csv"'},
        )
    content = export_html_report(scan)
    disp = "inline" if inline else "attachment"
    return HTMLResponse(
        content=content,
        headers={
            "Content-Disposition": f'{disp}; filename="tracelens-report-{short_id}.html"',
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "img-src data:; base-uri 'none'; frame-ancestors 'none';"
            ),
        },
    )


@app.get("/api/settings")
async def read_settings():
    summary = get_settings().public_summary()
    summary["cache_entries"] = storage.cache_count()
    summary["cooldown_entries"] = storage.cooldown_count()
    return summary


@app.put("/api/settings")
async def update_settings(payload: SettingsUpdate):
    mapping = {
        "emailrep_api_key": "EMAILREP_API_KEY",
        "github_token": "GITHUB_TOKEN",
        "veriphone_api_key": "VERIPHONE_API_KEY",
        "abstract_phone_api_key": "ABSTRACT_PHONE_API_KEY",
        "numverify_api_key": "NUMVERIFY_API_KEY",
        "default_phone_region": "DEFAULT_PHONE_REGION",
        "module_timeout_seconds": "MODULE_TIMEOUT_SECONDS",
        "cache_ttl_minutes": "CACHE_TTL_MINUTES",
        "holehe_timeout_seconds": "HOLEHE_TIMEOUT_SECONDS",
        "holehe_concurrency": "HOLEHE_CONCURRENCY",
        "holehe_delay_ms": "HOLEHE_DELAY_MS",
    }
    updates: dict[str, str | int] = {}
    key_changed = False
    for field, env_key in mapping.items():
        val = getattr(payload, field)
        if val is not None:
            if field == "default_phone_region":
                val = str(val).upper().strip()[:2] or "IN"
            if field.endswith("_key") or field == "github_token":
                key_changed = True
            updates[env_key] = val

    if updates:
        new_settings = write_env_updates(updates)
        reload_settings(new_settings)
    if key_changed:
        storage.clear_cooldowns(scope="collector")

    summary = get_settings().public_summary()
    summary["cache_entries"] = storage.cache_count()
    summary["cooldown_entries"] = storage.cooldown_count()
    return summary


@app.delete("/api/cache")
async def clear_cache():
    removed = storage.clear_cache()
    return {"cleared_entries": removed}


@app.delete("/api/cooldowns")
async def clear_cooldowns():
    removed = storage.clear_cooldowns()
    return {"cleared_entries": removed}


# --- DPDP Act 2023 / GDPR / CCPA Erasure Request Studio (Human-in-the-Loop) ---

class DomainAuditRequest(BaseModel):
    csv_or_domains: str
    force_refresh: bool = False


@app.get("/api/erasure/directory")
async def erasure_directory():
    return {"services": list_service_directory()}


@app.get("/api/erasure/requests")
async def list_erasure():
    items = storage.list_erasure_requests()
    for it in items:
        it["mailto_url"] = make_mailto_url(it)
    return {"requests": items}


@app.post("/api/erasure/requests")
async def create_erasure(payload: ErasureDraftRequest):
    draft = build_erasure_draft(
        scan_id=payload.scan_id,
        service_name=payload.service_name,
        service_domain=payload.service_domain,
        target_identifier=payload.target_identifier,
        framework=payload.framework,
        breach_context=payload.breach_context,
        recipient_email=payload.recipient_email,
        requester_name=payload.requester_name,
    )
    storage.save_erasure_request(draft)
    draft["mailto_url"] = make_mailto_url(draft)
    return draft


@app.patch("/api/erasure/requests/{req_id}")
async def update_erasure(req_id: str, payload: ErasureStatusUpdate):
    updated = storage.update_erasure_status(
        req_id, payload.status, payload.notes, utc_now_iso()
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Erasure request not found.")
    updated["mailto_url"] = make_mailto_url(updated)
    return updated


@app.delete("/api/erasure/requests/{req_id}")
async def delete_erasure(req_id: str):
    if not storage.delete_erasure_request(req_id):
        raise HTTPException(status_code=404, detail="Erasure request not found.")
    return {"deleted": True}


# --- User-Consented Browser Login CSV Breach Audit (Passwords Immediately Discarded) ---

@app.post("/api/audit/domains")
async def audit_domains(payload: DomainAuditRequest):
    try:
        return await audit_domains_against_breaches(
            payload.csv_or_domains, storage, force_refresh=payload.force_refresh
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Failed to fetch public breach catalog: {type(exc).__name__}",
        ) from exc


# Serve static frontend assets
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def index():
    idx = FRONTEND_DIR / "index.html"
    if not idx.exists():
        return JSONResponse({"error": "Frontend files missing"}, status_code=500)
    return FileResponse(str(idx))
