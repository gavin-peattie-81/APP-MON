"""Detection rules. Pure logic: feed events in, get findings out.

Thresholds are starting points from the build guide; tune them against two
weeks of your own traffic.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable
from urllib.parse import unquote_plus

from .config import is_allowlisted


@dataclass
class Finding:
    rule: str
    severity: str
    app: str
    key: str
    title: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Request:
    ts: datetime
    app: str
    ip: str
    method: str
    path: str
    status: int
    bytes: int = 0
    user_agent: str = ""
    host: str = ""


@dataclass
class AuthEvent:
    ts: datetime
    app: str
    event: str  # login_failed | login_success | admin_created | role_changed | api_key_created
    #             password_changed | email_changed | export
    ip: str = ""
    user: str = ""
    country: str = ""
    records: int = 0
    bytes: int = 0


SENSITIVE_PATHS = re.compile(
    r"(/\.env|/\.git|/\.svn|/\.aws|/\.ds_store|/wp-login\.php|/wp-admin|/xmlrpc\.php|/phpmyadmin|^/admin(/|$)"
    r"|/config\.(php|json|yml|yaml)|/server-status|/actuator|/vendor/phpunit|/cgi-bin|/\.htaccess|/backup"
    r"|/id_rsa|/web\.config|/etc/passwd)",
    re.IGNORECASE,
)

INJECTION = re.compile(
    r"('\s*(or|and)\s+['\d]|union\s+(all\s+)?select|sleep\s*\(|benchmark\s*\(|information_schema"
    r"|<\s*script|javascript:|onerror\s*=|onload\s*=|\$\{jndi:|\.\./\.\./|\.\.%2f|%00|\x00|/etc/passwd"
    r"|;\s*(cat|wget|curl|bash|sh)\s|\|\s*(cat|wget|curl)\s|\{\{.*\}\})",
    re.IGNORECASE,
)


class Window:
    """Timestamps (and optional values) per key within a sliding time window."""

    def __init__(self, span: timedelta):
        self.span = span
        self.items: dict[Any, deque] = defaultdict(deque)

    def add(self, key: Any, ts: datetime, value: Any = None) -> deque:
        q = self.items[key]
        q.append((ts, value))
        while q and q[0][0] < ts - self.span:
            q.popleft()
        return q

    def get(self, key: Any, now: datetime) -> deque:
        q = self.items.get(key, deque())
        while q and q[0][0] < now - self.span:
            q.popleft()
        return q

    def gc(self, now: datetime) -> None:
        for k in list(self.items):
            if not self.get(k, now):
                del self.items[k]


class Cooldown:
    """Stops a rule from re-firing for the same key on every event past its threshold."""

    def __init__(self, span: timedelta = timedelta(minutes=5)):
        self.span = span
        self.last: dict[Any, datetime] = {}

    def ready(self, key: Any, ts: datetime) -> bool:
        prev = self.last.get(key)
        if prev and ts - prev < self.span:
            return False
        self.last[key] = ts
        return True

    def gc(self, now: datetime) -> None:
        for k, v in list(self.last.items()):
            if now - v > self.span:
                del self.last[k]


class RequestRules:
    """Rules over HTTP request logs (Render request logs give IP, path, status, bytes)."""

    def __init__(self, login_paths: dict[str, list[str]] | None = None):
        self.login_paths = login_paths or {}
        self.probe = Window(timedelta(minutes=5))
        self.notfound = Window(timedelta(minutes=5))
        self.inj_blocked = Window(timedelta(minutes=10))
        self.app_reqs = Window(timedelta(minutes=5))
        self.ip_reqs = Window(timedelta(minutes=5))
        self.ip_bytes = Window(timedelta(minutes=10))
        self.login_fail = Window(timedelta(minutes=5))
        self.cool = Cooldown()

    def process(self, r: Request) -> list[Finding]:
        out: list[Finding] = []
        if is_allowlisted(r.ip):
            return out
        path = unquote_plus(r.path or "")

        # Injection probes
        if INJECTION.search(path):
            if r.status == 200 or r.status >= 500:
                out.append(Finding("injection", "high", r.app, f"{r.ip}|{r.path[:80]}",
                                   f"Injection pattern got {r.status} on {r.app}",
                                   {"ip": r.ip, "path": r.path[:500], "status": r.status, "user_agent": r.user_agent}))
            else:
                q = self.inj_blocked.add((r.app, r.ip), r.ts, path)
                if len(q) >= 5 and self.cool.ready(("inj", r.app, r.ip), r.ts):
                    out.append(Finding("injection", "low", r.app, f"blocked|{r.ip}",
                                       f"{len(q)} blocked injection attempts from {r.ip}",
                                       {"ip": r.ip, "samples": [v for _, v in list(q)[-5:]], "user_agent": r.user_agent}))

        # Path probing
        if r.status in (403, 404) and SENSITIVE_PATHS.search(path):
            q = self.probe.add((r.app, r.ip), r.ts, path)
            if len(q) >= 15 and self.cool.ready(("probe", r.app, r.ip), r.ts):
                out.append(Finding("path_probing", "low", r.app, r.ip,
                                   f"{len(q)} sensitive-path probes from {r.ip} in 5 min",
                                   {"ip": r.ip, "paths": sorted({v for _, v in q})[:15], "user_agent": r.user_agent}))
        elif r.status in (200,) and SENSITIVE_PATHS.search(path) and re.search(r"/\.(env|git)", path, re.I):
            out.append(Finding("path_probing", "critical", r.app, f"exposed|{r.path}",
                               f"Sensitive file served with 200: {r.path} on {r.app}",
                               {"ip": r.ip, "path": r.path, "bytes": r.bytes}))
        if r.status == 404:
            q = self.notfound.add((r.app, r.ip), r.ts)
            if len(q) >= 50 and self.cool.ready(("404", r.app, r.ip), r.ts):
                out.append(Finding("path_probing", "low", r.app, f"404|{r.ip}",
                                   f"{len(q)} 404s from {r.ip} in 5 min (scanner?)", {"ip": r.ip, "user_agent": r.user_agent}))

        # Brute force via login endpoint status codes
        lp = self.login_paths.get(r.app, [])
        if r.method == "POST" and r.status in (400, 401, 403, 422) and any(path.startswith(p) for p in lp):
            q = self.login_fail.add((r.app, r.ip), r.ts)
            if len(q) >= 10 and self.cool.ready(("bf", r.app, r.ip), r.ts):
                out.append(Finding("brute_force", "medium", r.app, r.ip,
                                   f"{len(q)} failed logins from {r.ip} in 5 min", {"ip": r.ip, "path": r.path}))

        # Error spike (per app)
        q = self.app_reqs.add(r.app, r.ts, r.status)
        errors = sum(1 for _, s in q if s >= 500)
        if r.status >= 500 and errors >= 20 and errors / len(q) > 0.2 and self.cool.ready(("5xx", r.app), r.ts):
            out.append(Finding("error_spike", "medium", r.app, "5xx",
                               f"{errors} server errors of {len(q)} requests in 5 min on {r.app}",
                               {"errors": errors, "requests": len(q)}))

        # Traffic from one source
        q = self.ip_reqs.add((r.app, r.ip), r.ts)
        if len(q) >= 600 and self.cool.ready(("rate", r.app, r.ip), r.ts):
            out.append(Finding("traffic_spike", "medium", r.app, r.ip,
                               f"{len(q)} requests from {r.ip} in 5 min", {"ip": r.ip, "user_agent": r.user_agent}))

        # Bulk download by one source
        q = self.ip_bytes.add((r.app, r.ip), r.ts, r.bytes)
        total = sum(v or 0 for _, v in q)
        if total >= 200 * 1024 * 1024 and self.cool.ready(("bytes", r.app, r.ip), r.ts):
            out.append(Finding("bulk_data_access", "high", r.app, r.ip,
                               f"{total // (1024 * 1024)} MB served to {r.ip} in 10 min", {"ip": r.ip, "bytes": total}))
        return out

    def gc(self, now: datetime) -> None:
        for w in (self.probe, self.notfound, self.inj_blocked, self.app_reqs, self.ip_reqs, self.ip_bytes, self.login_fail):
            w.gc(now)
        self.cool.gc(now)


class AuthRules:
    """Rules over auth and admin events that apps post to /ingest."""

    def __init__(self, export_records: int = 5000, export_bytes: int = 50 * 1024 * 1024):
        self.export_records = export_records
        self.export_bytes = export_bytes
        self.fail_by_ip = Window(timedelta(minutes=5))
        self.users_by_ip = Window(timedelta(minutes=10))
        self.fail_by_user = Window(timedelta(minutes=15))
        self.success_by_user = Window(timedelta(hours=1))
        self.sensitive_change = Window(timedelta(hours=1))
        self.export_history: dict[tuple, deque] = defaultdict(lambda: deque(maxlen=50))
        self.cool = Cooldown()

    def process(self, e: AuthEvent) -> list[Finding]:
        out: list[Finding] = []
        if e.event == "login_failed":
            if is_allowlisted(e.ip):
                return out
            q = self.fail_by_ip.add((e.app, e.ip), e.ts)
            if len(q) >= 10 and self.cool.ready(("bf", e.app, e.ip), e.ts):
                out.append(Finding("brute_force", "medium", e.app, e.ip,
                                   f"{len(q)} failed logins from {e.ip} in 5 min", {"ip": e.ip, "last_user": e.user}))
            q = self.users_by_ip.add((e.app, e.ip), e.ts, e.user)
            users = {v for _, v in q if v}
            if len(users) >= 20 and self.cool.ready(("cs", e.app, e.ip), e.ts):
                out.append(Finding("credential_stuffing", "high", e.app, e.ip,
                                   f"{len(users)} usernames failed from {e.ip} in 10 min",
                                   {"ip": e.ip, "sample_users": sorted(users)[:10]}))
            if e.user:
                self.fail_by_user.add((e.app, e.user), e.ts)

        elif e.event == "login_success":
            if e.user:
                fails = self.fail_by_user.get((e.app, e.user), e.ts)
                if len(fails) >= 5:
                    out.append(Finding("login_after_failures", "high", e.app, e.user,
                                       f"{e.user} logged in after {len(fails)} failures",
                                       {"user": e.user, "ip": e.ip, "country": e.country, "failures": len(fails)}))
                if e.country:
                    prev = self.success_by_user.get((e.app, e.user), e.ts)
                    others = {c for _, c in prev if c and c != e.country}
                    if others:
                        out.append(Finding("impossible_travel", "high", e.app, e.user,
                                           f"{e.user} logged in from {e.country} and {', '.join(sorted(others))} within 1 hour",
                                           {"user": e.user, "ip": e.ip, "countries": sorted(others | {e.country})}))
                    self.success_by_user.add((e.app, e.user), e.ts, e.country)

        elif e.event in ("admin_created", "role_changed", "api_key_created"):
            out.append(Finding("privilege_change", "high", e.app, f"{e.event}|{e.user}|{e.ts.isoformat()}",
                               f"{e.event.replace('_', ' ')}: {e.user or 'unknown'} on {e.app}",
                               {"event": e.event, "user": e.user, "ip": e.ip, "country": e.country}))

        elif e.event in ("password_changed", "email_changed"):
            if e.user:
                self.sensitive_change.add((e.app, e.user), e.ts, e.event)

        elif e.event == "export":
            hist = self.export_history[(e.app, e.user)]
            usual = (sum(hist) / len(hist)) if hist else 0
            reasons = []
            if e.records >= self.export_records:
                reasons.append(f"{e.records} records")
            if e.bytes >= self.export_bytes:
                reasons.append(f"{e.bytes // (1024 * 1024)} MB")
            if len(hist) >= 5 and usual > 0 and e.records > 10 * usual:
                reasons.append(f"{e.records} records vs usual {usual:.0f}")
            recent_change = self.sensitive_change.get((e.app, e.user), e.ts) if e.user else ()
            if recent_change:
                reasons.append("follows a password/email change within 1 hour")
            hist.append(e.records)
            if reasons:
                sev = "high"
                out.append(Finding("bulk_data_access", sev, e.app, f"export|{e.user}",
                                   f"Large or unusual export by {e.user or 'unknown'} on {e.app}",
                                   {"user": e.user, "ip": e.ip, "reasons": reasons}))
        return out

    def gc(self, now: datetime) -> None:
        for w in (self.fail_by_ip, self.users_by_ip, self.fail_by_user, self.success_by_user, self.sensitive_change):
            w.gc(now)
        self.cool.gc(now)


_KV = re.compile(r'(\w+)=("((?:[^"\\]|\\.)*)"|\S+)')


def parse_render_request_log(entry: dict, app_by_service: dict[str, str]) -> Request | None:
    """Turn one Render request-log entry into a Request."""
    labels = {l["name"]: l["value"] for l in entry.get("labels", [])}
    if labels.get("type") != "request":
        return None
    kv = {}
    for m in _KV.finditer(entry.get("message", "")):
        kv[m.group(1)] = m.group(3) if m.group(3) is not None else m.group(2)
    ts_raw = entry.get("timestamp", "")
    try:
        # Render gives nanoseconds; Python handles microseconds.
        ts = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", ts_raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    svc = labels.get("resource", "")
    try:
        status = int(labels.get("statusCode", "0"))
    except ValueError:
        status = 0
    try:
        size = int(kv.get("responseBytes", "0"))
    except ValueError:
        size = 0
    return Request(
        ts=ts,
        app=app_by_service.get(svc, svc),
        ip=kv.get("clientIP", ""),
        method=labels.get("method", ""),
        path=labels.get("path", ""),
        status=status,
        bytes=size,
        user_agent=kv.get("userAgent", ""),
        host=labels.get("host", ""),
    )


def run_all(rules: RequestRules, reqs: Iterable[Request]) -> list[Finding]:
    out: list[Finding] = []
    for r in reqs:
        out.extend(rules.process(r))
    return out
