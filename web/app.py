"""FastAPI application for the netmon web dashboard (Phases 1 & 2)."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .db import get_db_path, get_netmon_dir, init_db
from .importer import import_all
from .queries import (
    get_device_detail_context,
    get_devices_context,
    get_history_context,
    get_status_context,
    merge_private_mac_device,
    read_incident_snapshot,
    update_device,
)
from .scanner import sync_inventory

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(WEB_DIR / "templates"))


def _sync_passive() -> None:
    db = get_db_path()
    root = get_netmon_dir()
    import_all(root, db)
    sync_inventory(db, root, run_active_probes=False)


async def _periodic_import_loop(stop_event: asyncio.Event, interval_s: float = 10.0) -> None:
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(_sync_passive)
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db(get_db_path())
    _sync_passive()
    stop_event = asyncio.Event()
    task = asyncio.create_task(_periodic_import_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        await task


app = FastAPI(title="netmon web", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Block cross-site state-changing requests (drive-by CSRF from external websites)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch and sec_fetch not in ("same-origin", "same-site", "none"):
            from fastapi.responses import PlainTextResponse
            return PlainTextResponse("Cross-site request blocked", status_code=403)
        origin = (request.headers.get("origin") or "").strip()
        host = (request.headers.get("host") or "").strip().lower()
        if origin and origin != "null" and host:
            from urllib.parse import urlparse
            origin_host = (urlparse(origin).netloc or "").lower()
            if origin_host and origin_host != host:
                from fastapi.responses import PlainTextResponse
                return PlainTextResponse("Origin mismatch", status_code=403)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'",
    )
    return response


@app.get("/", response_class=HTMLResponse)
def status_page(request: Request):
    _sync_passive()
    ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update({"request": request, "active_page": "status"})
    return TEMPLATES.TemplateResponse(request, "status.html", ctx)


@app.get("/partials/status", response_class=HTMLResponse)
def status_partial(request: Request):
    _sync_passive()
    ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update({"request": request, "active_page": "status"})
    return TEMPLATES.TemplateResponse(request, "partials/status_partial.html", ctx)


@app.get("/devices", response_class=HTMLResponse)
def devices_page(
    request: Request,
    node: str = Query("all"),
    status: str = Query("all"),
    q: str = Query(""),
    scanned: int = Query(0),
    oui_updated: int = Query(0),
    oui_error: int = Query(0),
):
    from .oui import get_oui_status

    _sync_passive()
    ctx = get_devices_context(node=node, status=status, q=q, db_path=get_db_path())
    ctx.update(
        {
            "request": request,
            "active_page": "devices",
            "scanned": bool(scanned),
            "oui_updated": bool(oui_updated),
            "oui_error": bool(oui_error),
            "oui_status": get_oui_status(),
        }
    )
    return TEMPLATES.TemplateResponse(request, "devices.html", ctx)


@app.post("/devices/scan")
def devices_scan():
    db = get_db_path()
    root = get_netmon_dir()
    import_all(root, db)
    sync_inventory(db, root, run_active_probes=True)
    return RedirectResponse(url="/devices?scanned=1", status_code=303)


@app.post("/devices/refresh-oui")
def devices_refresh_oui():
    from .oui import refresh_oui_csv

    try:
        refresh_oui_csv()
        _sync_passive()
        return RedirectResponse(url="/devices?oui_updated=1", status_code=303)
    except Exception:
        return RedirectResponse(url="/devices?oui_error=1", status_code=303)


@app.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail_page(request: Request, device_id: int, saved: int = Query(0)):
    _sync_passive()
    ctx = get_device_detail_context(device_id, get_db_path())
    if ctx is None:
        raise HTTPException(status_code=404, detail="Device not found")
    status_ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update(
        {
            "request": request,
            "active_page": "devices",
            "saved": bool(saved),
            "unknown_count": status_ctx["unknown_count"],
        }
    )
    return TEMPLATES.TemplateResponse(request, "device_detail.html", ctx)


@app.post("/devices/{device_id}/update")
def device_update(
    device_id: int,
    nickname: str = Form(""),
    device_type: str = Form("other"),
    status: str = Form("unknown"),
    notes: str = Form(""),
):
    ok = update_device(device_id, nickname, device_type, status, notes, get_db_path())
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    return RedirectResponse(url=f"/devices/{device_id}?saved=1", status_code=303)


@app.post("/devices/{device_id}/quick-claim")
def device_quick_claim(
    device_id: int,
    status: str = Form("known"),
    next_url: str = Form("/devices"),
):
    from .queries import set_device_status

    ok = set_device_status(device_id, status, get_db_path())
    if not ok:
        raise HTTPException(status_code=404, detail="Device not found")
    safe_next = next_url if next_url.startswith("/") and not next_url.startswith("//") else "/devices"
    return RedirectResponse(url=safe_next, status_code=303)


@app.post("/devices/{device_id}/confirm-merge")
def device_confirm_merge(
    device_id: int,
    target_device_id: int = Form(...),
    next_url: str = Form("/devices"),
):
    ok = merge_private_mac_device(device_id, target_device_id, get_db_path())
    if not ok:
        raise HTTPException(status_code=404, detail="Device merge failed")
    safe_next = next_url if next_url.startswith("/") and not next_url.startswith("//") else "/devices"
    return RedirectResponse(url=safe_next, status_code=303)


@app.get("/history", response_class=HTMLResponse)
def history_page(
    request: Request,
    window: str = Query("today", pattern="^(today|7d)$"),
    category: str = Query("all", pattern="^(all|outage|radio|device|deco)$"),
    day: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
):
    _sync_passive()
    ctx = get_history_context(window=window, category=category, day=day, db_path=get_db_path(), netmon_dir=get_netmon_dir())
    status_ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update({"request": request, "active_page": "history", "unknown_count": status_ctx["unknown_count"]})
    return TEMPLATES.TemplateResponse(request, "history.html", ctx)


@app.get("/incidents/{name}", response_class=HTMLResponse)
def incident_detail(request: Request, name: str):
    content = read_incident_snapshot(name, get_netmon_dir())
    if content is None:
        raise HTTPException(status_code=404, detail="Incident snapshot not found")
    return TEMPLATES.TemplateResponse(
        request,
        "incident.html",
        {"request": request, "active_page": "history", "name": name, "content": content},
    )


@app.post("/speedtest/run")
def run_speedtest_now(next_url: str = Form("/")):
    import subprocess
    import sys

    root = get_netmon_dir()
    script = root / "speedtest_probe.py"
    if script.is_file():
        subprocess.Popen(
            [sys.executable, str(script)],
            cwd=str(root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    safe_next = next_url if next_url.startswith("/") and not next_url.startswith("//") else "/"
    sep = "&" if "?" in safe_next else "?"
    return RedirectResponse(url=f"{safe_next}{sep}speedtest=started", status_code=303)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(WEB_DIR / "static" / "favicon.svg", media_type="image/svg+xml")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
