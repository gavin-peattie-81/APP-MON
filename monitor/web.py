"""Web service: dashboard (basic auth), auth-event ingest (bearer token) and health check.

Run with:  uvicorn monitor.web:app --host 0.0.0.0 --port $PORT
"""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from . import db
from .alerts import SEVERITIES, send_alert
from .config import load_targets, settings



@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="App Monitor", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
basic = HTTPBasic(auto_error=False)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def require_user(request: Request, creds: HTTPBasicCredentials | None = Depends(basic)) -> str:
    if not settings.dashboard_password:
        raise HTTPException(503, "DASHBOARD_PASSWORD is not set")
    ok = creds is not None and secrets.compare_digest(creds.username.encode(), settings.dashboard_user.encode()) \
        and secrets.compare_digest(creds.password.encode(), settings.dashboard_password.encode())
    if not ok:
        raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": 'Basic realm="app-mon"'})
    if request.method == "POST":  # basic CSRF guard: form posts must come from this site
        origin = request.headers.get("origin") or request.headers.get("referer") or ""
        if origin and urlparse(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "Cross-site request refused")
    return creds.username


# ------------------------------------------------------------------ health

@app.get("/healthz")
def healthz():
    hb = db.get_state("worker:heartbeat")
    age = None
    if hb:
        age = int((datetime.now(timezone.utc) - datetime.fromisoformat(hb.replace("Z", "+00:00"))).total_seconds())
    return {"ok": True, "worker_heartbeat_age_seconds": age}


# ------------------------------------------------------------------ ingest

EventName = Literal[
    "login_failed", "login_success", "admin_created", "role_changed", "api_key_created",
    "password_changed", "email_changed", "export",
]

_SECRETISH = re.compile(r"(password|passwd|secret|token|api[_-]?key|authorization|card|cvv)", re.I)


class Event(BaseModel):
    app: str = Field(max_length=100)
    event: EventName
    timestamp: datetime | None = None
    ip: str = Field(default="", max_length=64)
    user: str = Field(default="", max_length=200)
    country: str = Field(default="", max_length=8)
    records: int = 0
    bytes: int = 0
    extra: dict = Field(default_factory=dict)


def _redact(d: dict) -> dict:
    return {k: ("[redacted]" if _SECRETISH.search(k) else v) for k, v in list(d.items())[:30]}


@app.post("/ingest")
async def ingest(request: Request, events: Event | list[Event]):
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not settings.ingest_token or not secrets.compare_digest(token.encode(), settings.ingest_token.encode()):
        raise HTTPException(401, "Bad token")
    items = events if isinstance(events, list) else [events]
    if len(items) > 500:
        raise HTTPException(413, "At most 500 events per request")
    now = datetime.now(timezone.utc)
    with db.connect() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                """INSERT INTO auth_events (ts, app, event, ip, username, country, records, bytes, extra)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                [
                    (e.timestamp or now, e.app, e.event, e.ip, e.user, e.country.upper(), e.records, e.bytes,
                     json.dumps(_redact(e.extra), default=str))
                    for e in items
                ],
            )
    return {"accepted": len(items)}


# ------------------------------------------------------------------ dashboard

@app.get("/", response_class=HTMLResponse)
def index(request: Request, user: str = Depends(require_user), severity: str = "", app_name: str = "",
          status: str = "", days: int = 7):
    days = max(1, min(days, 365))
    where, params = ["last_seen > now() - make_interval(days => %s)"], [days]
    if severity in SEVERITIES:
        where.append("severity = %s"); params.append(severity)
    if app_name:
        where.append("app = %s"); params.append(app_name)
    if status:
        where.append("status = %s"); params.append(status)
    sql_where = " AND ".join(where)
    with db.connect() as conn:
        alerts = conn.execute(
            f"SELECT * FROM alerts WHERE {sql_where} ORDER BY last_seen DESC LIMIT 300", params
        ).fetchall()
        by_sev = conn.execute(
            f"SELECT severity, count(*) n FROM alerts WHERE {sql_where} GROUP BY severity", params
        ).fetchall()
        by_app = conn.execute(
            f"SELECT app, count(*) n FROM alerts WHERE {sql_where} GROUP BY app ORDER BY n DESC LIMIT 20", params
        ).fetchall()
        by_rule = conn.execute(
            f"SELECT rule, count(*) n FROM alerts WHERE {sql_where} GROUP BY rule ORDER BY n DESC", params
        ).fetchall()
        apps = [r["app"] for r in conn.execute("SELECT DISTINCT app FROM alerts ORDER BY app").fetchall()]
    sev_counts = {s: 0 for s in SEVERITIES}
    sev_counts.update({r["severity"]: r["n"] for r in by_sev})
    return templates.TemplateResponse(request, "index.html", {
        "alerts": alerts, "sev_counts": sev_counts, "by_app": by_app, "by_rule": by_rule, "apps": apps,
        "f": {"severity": severity, "app_name": app_name, "status": status, "days": days},
        "health": healthz(), "user": user,
    })


@app.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_detail(request: Request, alert_id: int, user: str = Depends(require_user)):
    with db.connect() as conn:
        a = conn.execute("SELECT * FROM alerts WHERE id = %s", (alert_id,)).fetchone()
    if not a:
        raise HTTPException(404)
    return templates.TemplateResponse(request, "alert.html", {"a": a, "runbook": settings.runbook_url, "user": user})


@app.post("/alerts/{alert_id}/status")
def set_status(alert_id: int, status: str = Form(...), user: str = Depends(require_user)):
    if status not in ("open", "acked", "real", "false_alarm"):
        raise HTTPException(400)
    with db.connect() as conn:
        conn.execute(
            "UPDATE alerts SET status = %s, acked_by = %s, acked_at = now() WHERE id = %s",
            (status, user, alert_id),
        )
    return RedirectResponse(f"/alerts/{alert_id}", status_code=303)


@app.get("/rules", response_class=HTMLResponse)
def rules(request: Request, user: str = Depends(require_user)):
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT rule, count(*) fired,
                      count(*) FILTER (WHERE status = 'real') real,
                      count(*) FILTER (WHERE status = 'false_alarm') false_alarm,
                      sum(count) events
               FROM alerts WHERE first_seen > now() - interval '30 days'
               GROUP BY rule ORDER BY fired DESC"""
        ).fetchall()
    for r in rows:
        judged = r["real"] + r["false_alarm"]
        r["precision"] = round(100 * r["real"] / judged) if judged else None
    return templates.TemplateResponse(request, "rules.html", {"rows": rows, "user": user})


@app.get("/targets", response_class=HTMLResponse)
def targets(request: Request, user: str = Depends(require_user)):
    ts = load_targets()
    rows = []
    for t in ts:
        urls = t.urls or (db.get_state(f"urls:{t.service_id}", []) if t.service_id else [])
        rows.append({"t": t, "urls": urls, "last_deploy": db.get_state(f"last_deploy:{t.service_id}")})
    return templates.TemplateResponse(request, "targets.html", {"rows": rows, "user": user})


@app.post("/test-alert")
def test_alert(severity: str = Form("medium"), user: str = Depends(require_user)):
    if severity not in SEVERITIES:
        raise HTTPException(400)
    aid = send_alert(severity, f"Test alert ({severity}) sent by {user}",
                     {"note": "Checking the alert path end to end."},
                     rule="test", app="app-mon", key=f"test|{datetime.now(timezone.utc).isoformat()}")
    return RedirectResponse(f"/alerts/{aid}", status_code=303)

