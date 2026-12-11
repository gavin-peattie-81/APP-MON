"""Background worker: polls Render logs, runs rules and probes, watches Render, pings the heartbeat.

Run with:  python -m monitor.worker
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

import httpx

from . import db, probes, render_watch
from .alerts import send_alert, send_digest
from .config import Target, load_targets, settings
from .render_api import RenderAPI
from .rules import AuthEvent, AuthRules, Finding, RequestRules, parse_render_request_log

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("monitor.worker")

LOG_LAG = timedelta(seconds=30)  # give Render time to index logs
MAX_CATCHUP = timedelta(hours=1)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _logs_link(service_id: str) -> str:
    return f"https://dashboard.render.com/web/{service_id}/logs" if service_id else ""


class Worker:
    def __init__(self) -> None:
        self.targets: list[Target] = load_targets()
        self.by_service = {t.service_id: t.name for t in self.targets if t.service_id}
        self.service_by_app = {t.name: t.service_id for t in self.targets}
        self.request_rules = RequestRules({t.name: t.login_paths for t in self.targets if t.login_paths})
        self.auth_rules = AuthRules()
        self.api = RenderAPI() if settings.render_api_key else None
        self.next_run: dict[str, float] = {}
        self.failures: dict[str, int] = {}

    # ------------------------------------------------------------ helpers
    def _emit(self, findings: list[Finding]) -> None:
        for f in findings:
            send_alert(f.severity, f.title, f.details, _logs_link(self.service_by_app.get(f.app, "")),
                       rule=f.rule, app=f.app, key=f.key)

    def _due(self, name: str, every: int) -> bool:
        now = time.monotonic()
        if now >= self.next_run.get(name, 0):
            self.next_run[name] = now + every
            return True
        return False

    def _safe(self, name: str, fn) -> None:
        try:
            fn()
            self.failures[name] = 0
        except Exception as exc:
            log.exception("%s failed", name)
            self.failures[name] = self.failures.get(name, 0) + 1
            if self.failures[name] == 3:
                send_alert("high", f"Monitor task '{name}' failing repeatedly", {"error": str(exc)[:500]},
                           rule="monitor", app="app-mon", key=name)

    # ------------------------------------------------------------ tasks
    def poll_logs(self) -> None:
        if not self.api:
            return
        web_ids = [t.service_id for t in self.targets if t.service_id and t.kind == "web"]
        if not web_ids:
            return
        end = datetime.now(timezone.utc) - LOG_LAG
        cursor = db.get_state("logs:cursor")
        start = datetime.fromisoformat(cursor.replace("Z", "+00:00")) if cursor else end - timedelta(minutes=5)
        start = max(start, end - MAX_CATCHUP)
        if start >= end:
            return
        total = 0
        for i in range(0, len(web_ids), 10):  # the logs API takes several resources per call
            batch = web_ids[i : i + 10]
            s, e = _iso(start), _iso(end)
            for _ in range(50):  # page limit per poll
                page = self.api.logs(batch, s, e)
                for entry in page.get("logs", []):
                    req = parse_render_request_log(entry, self.by_service)
                    if req:
                        total += 1
                        self._emit(self.request_rules.process(req))
                if not page.get("hasMore"):
                    break
                s, e = page["nextStartTime"], page["nextEndTime"]
        db.set_state("logs:cursor", _iso(end))
        self.request_rules.gc(end)
        log.info("processed %d request logs", total)

    def poll_auth_events(self) -> None:
        last = db.get_state("auth:cursor", 0)
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM auth_events WHERE id > %s ORDER BY id LIMIT 5000", (last,)
            ).fetchall()
        for r in rows:
            ev = AuthEvent(ts=r["ts"], app=r["app"], event=r["event"], ip=r["ip"], user=r["username"],
                           country=r["country"], records=r["records"], bytes=r["bytes"])
            self._emit(self.auth_rules.process(ev))
        if rows:
            db.set_state("auth:cursor", rows[-1]["id"])
            self.auth_rules.gc(datetime.now(timezone.utc))

    def run_probes(self) -> None:
        probes.run_probes(self.targets)

    def watch_render(self) -> None:
        if self.api:
            render_watch.watch(self.api)

    def daily(self) -> None:
        now = datetime.now(timezone.utc)
        today = now.date().isoformat()
        if now.hour >= settings.digest_hour_utc and db.get_state("digest:last") != today:
            send_digest()
            db.prune(settings.retention_days)
            db.set_state("digest:last", today)

    def heartbeat(self) -> None:
        if settings.heartbeat_url:
            httpx.get(settings.heartbeat_url, timeout=10)
        db.set_state("worker:heartbeat", _iso(datetime.now(timezone.utc)))

    # ------------------------------------------------------------ loop
    def run_forever(self) -> None:
        db.init_db()
        log.info("worker started: %d targets, render api %s", len(self.targets), "on" if self.api else "off")
        if not self.api:
            log.warning("RENDER_API_KEY or RENDER_OWNER_ID missing: log rules and Render watch are off")
        while True:
            # Render watch runs first so probes know the URLs and deploy windows.
            if self._due("render_watch", settings.render_watch_seconds):
                self._safe("render_watch", self.watch_render)
            if self._due("logs", settings.log_poll_seconds):
                self._safe("logs", self.poll_logs)
            self._safe("auth_events", self.poll_auth_events)
            if self._due("probes", settings.probe_seconds):
                self._safe("probes", self.run_probes)
            if self._due("daily", 600):
                self._safe("daily", self.daily)
            if self._due("heartbeat", 120):
                self._safe("heartbeat", self.heartbeat)
            time.sleep(15)


def main() -> None:
    Worker().run_forever()


if __name__ == "__main__":
    main()
