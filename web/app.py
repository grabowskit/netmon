"""FastAPI application for the netmon read-only dashboard (Phase 1)."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .db import get_db_path, get_netmon_dir, init_db
from .importer import import_all
from .queries import get_history_context, get_status_context, read_incident_snapshot

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(WEB_DIR / "templates"))


async def _periodic_import_loop(stop_event: asyncio.Event, interval_s: float = 10.0) -> None:
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(import_all, get_netmon_dir(), get_db_path())
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db(get_db_path())
    import_all(get_netmon_dir(), get_db_path())
    stop_event = asyncio.Event()
    task = asyncio.create_task(_periodic_import_loop(stop_event))
    try:
        yield
    finally:
        stop_event.set()
        await task


app = FastAPI(title="netmon web", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")


@app.get("/", response_class=HTMLResponse)
def status_page(request: Request):
    import_all(get_netmon_dir(), get_db_path())
    ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update({"request": request, "active_page": "status"})
    return TEMPLATES.TemplateResponse(request, "status.html", ctx)


@app.get("/partials/status", response_class=HTMLResponse)
def status_partial(request: Request):
    import_all(get_netmon_dir(), get_db_path())
    ctx = get_status_context(get_db_path(), get_netmon_dir())
    ctx.update({"request": request, "active_page": "status"})
    return TEMPLATES.TemplateResponse(request, "partials/status_partial.html", ctx)


@app.get("/history", response_class=HTMLResponse)
def history_page(
    request: Request,
    window: str = Query("today", pattern="^(today|7d)$"),
    category: str = Query("all", pattern="^(all|outage|radio|device|deco)$"),
    day: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
):
    import_all(get_netmon_dir(), get_db_path())
    ctx = get_history_context(window=window, category=category, day=day, db_path=get_db_path(), netmon_dir=get_netmon_dir())
    ctx.update({"request": request, "active_page": "history"})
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


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
