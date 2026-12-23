import os
from pathlib import Path
from threading import Lock
from typing import Literal
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .core import normalize_domain
from .collectors import live
from .store import Store

def create_app(db_path=None):
    app = FastAPI(title="SurfaceScope", version="0.3.0")
    store = Store(db_path or os.getenv("SURFACESCOPE_DB", "data/surface.db"))
    lock = Lock()
    static = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=static), name="static")

    class ScopeRequest(BaseModel):
        domain: str = Field(max_length=253)
        authorized: bool = False

    class RunRequest(BaseModel):
        domain: str = Field(max_length=253)
        mode: Literal["live"] = "live"

    def domain_or_400(value):
        try:
            return normalize_domain(value)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/")
    def index():
        return FileResponse(static / "index.html")

    @app.get("/api/config")
    def config():
        return {"live_enabled": True}

    @app.get("/api/scopes")
    def scopes():
        return store.scopes()

    @app.post("/api/scopes", status_code=201)
    def add_scope(req: ScopeRequest):
        if not req.authorized:
            raise HTTPException(400, "Confirm permission to monitor this domain.")
        domain = domain_or_400(req.domain)
        store.authorize(domain)
        return {"domain": domain}

    @app.post("/api/assessments", status_code=201)
    def run(req: RunRequest):
        domain = domain_or_400(req.domain)
        if not store.allowed(domain):
            raise HTTPException(403, "Domain is not in the approved scope list.")
        if not lock.acquire(blocking=False):
            raise HTTPException(409, "An assessment is already running.")
        try:
            result = live(domain)
            return store.save(domain, req.mode, result)
        finally:
            lock.release()

    @app.get("/api/assessments")
    def history(domain: str, mode: Literal["live"] = "live"):
        domain = domain_or_400(domain)
        if not store.allowed(domain):
            raise HTTPException(404, "Unknown scope")
        return store.history(domain, mode)

    return app
