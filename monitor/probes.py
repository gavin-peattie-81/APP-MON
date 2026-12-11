"""External probes: uptime, TLS expiry, DNS changes and page integrity."""
from __future__ import annotations

import hashlib
import logging
import re
import socket
import ssl
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.resolver
import httpx

from . import db
from .alerts import send_alert
from .config import Target, settings

log = logging.getLogger("monitor.probes")
UA = "app-mon/1.0 (+integrity probe)"


class _ScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self.inline = 0

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.scripts.append(src)
            else:
                self.inline += 1


def script_sources(html: str, base_url: str) -> list[str]:
    p = _ScriptParser()
    p.feed(html)
    out = set()
    for src in p.scripts:
        full = urljoin(base_url, src)
        u = urlparse(full)
        out.add(f"{u.scheme}://{u.netloc}{u.path}")  # drop query strings (cache busters)
    return sorted(out)


def script_domains(sources: list[str], own_host: str) -> list[str]:
    return sorted({urlparse(s).netloc for s in sources if urlparse(s).netloc and urlparse(s).netloc != own_host})


def normalize_html(html: str) -> str:
    """Remove per-request noise (nonces, CSRF tokens) before hashing."""
    html = re.sub(r'nonce="[^"]*"', "", html)
    html = re.sub(r'(name="csrf[^"]*"\s+content=")[^"]*"', r"\1", html, flags=re.I)
    html = re.sub(r'(value=")[A-Za-z0-9_\-+/=]{24,}(")', r"\1\2", html)
    return re.sub(r"\s+", " ", html).strip()


def in_deploy_window(service_id: str) -> bool:
    if not service_id:
        return False
    last = db.get_state(f"last_deploy:{service_id}")
    if not last:
        return False
    try:
        ts = datetime.fromisoformat(last.replace("Z", "+00:00"))
    except ValueError:
        return False
    return datetime.now(timezone.utc) - ts < timedelta(minutes=settings.deploy_quiet_minutes)


def urls_for(t: Target) -> list[str]:
    if t.urls:
        return t.urls
    return db.get_state(f"urls:{t.service_id}", []) if t.service_id else []


# ---------------------------------------------------------------- uptime

def check_uptime(t: Target, client: httpx.Client) -> None:
    for base in urls_for(t):
        key = f"uptime:{base}"
        state = db.get_state(key, {"fails": 0, "down": False})
        error = None
        try:
            r = client.get(base + "/", timeout=60)
            if r.status_code >= 500:
                error = f"HTTP {r.status_code}"
        except httpx.HTTPError as exc:
            error = f"{type(exc).__name__}: {exc}"[:200]
        if error:
            state["fails"] += 1
            if state["fails"] >= 2 and not state["down"]:
                state["down"] = True
                send_alert("high", f"{t.name} is down ({base})", {"error": error, "url": base, "owner": t.owner},
                           base, rule="uptime", app=t.name, key=base)
        else:
            if state["down"]:
                send_alert("medium", f"{t.name} recovered ({base})", {"url": base}, base,
                           rule="uptime", app=t.name, key=base + "|recovered")
            state = {"fails": 0, "down": False}
        db.set_state(key, state)


# ---------------------------------------------------------------- TLS

def cert_expiry(host: str, port: int = 443) -> datetime:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=15) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)


def check_tls(t: Target) -> None:
    for base in urls_for(t):
        u = urlparse(base)
        if u.scheme != "https" or not u.hostname:
            continue
        try:
            exp = cert_expiry(u.hostname)
        except (OSError, ssl.SSLError, KeyError) as exc:
            send_alert("high", f"TLS check failed for {u.hostname}", {"error": str(exc)[:300]}, base,
                       rule="tls_expiry", app=t.name, key=f"{u.hostname}|error")
            continue
        days = (exp - datetime.now(timezone.utc)).days
        if days < settings.tls_warn_days:
            sev = "critical" if days < 3 else "high"
            send_alert(sev, f"TLS certificate for {u.hostname} expires in {days} days",
                       {"host": u.hostname, "expires": exp.isoformat()}, base,
                       rule="tls_expiry", app=t.name, key=u.hostname)


# ---------------------------------------------------------------- DNS

def resolve_records(host: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 10
    labels = host.split(".")
    apex = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for rtype, name in (("CNAME", host), ("A", host), ("AAAA", host), ("NS", apex)):
        try:
            ans = resolver.resolve(name, rtype)
            out[rtype] = sorted(r.to_text().rstrip(".").lower() for r in ans)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            out[rtype] = []
        except dns.exception.DNSException as exc:
            log.warning("dns %s %s failed: %s", rtype, name, exc)
    return out


def check_dns(t: Target) -> None:
    for base in urls_for(t):
        host = urlparse(base).hostname or ""
        if not host or host.endswith(".onrender.com"):
            continue  # Render owns these records
        key = f"dns:{host}"
        current = resolve_records(host)
        prev = db.get_state(key)
        if prev is None:
            db.set_state(key, current)
            continue
        changed = {r: {"was": prev.get(r), "now": v} for r, v in current.items() if r in prev and prev.get(r) != v}
        if changed:
            sev = "high" if any(r in changed for r in ("NS", "CNAME")) else "medium"
            send_alert(sev, f"DNS records changed for {host}", {"host": host, "changes": changed}, base,
                       rule="dns_change", app=t.name, key=f"{host}|{sorted(changed)}")
        db.set_state(key, {**prev, **current})


# ---------------------------------------------------------------- page integrity

def check_pages(t: Target, client: httpx.Client) -> None:
    deploying = in_deploy_window(t.service_id)
    for base in urls_for(t):
        host = urlparse(base).netloc
        for page in t.key_pages:
            url = base + page
            try:
                r = client.get(url, timeout=60)
            except httpx.HTTPError as exc:
                log.info("page fetch failed %s: %s", url, exc)
                continue
            if r.status_code != 200 or "html" not in r.headers.get("content-type", ""):
                continue
            html = r.text
            sources = script_sources(html, url)
            current = {
                "html_hash": hashlib.sha256(normalize_html(html).encode()).hexdigest(),
                "scripts": sources,
                "script_domains": script_domains(sources, host),
            }
            key = f"page:{url}"
            prev = db.get_state(key)
            db.set_state(key, current)
            if prev is None or deploying:
                continue  # first sight, or expected change during a deploy: re-baseline quietly
            new_domains = sorted(set(current["script_domains"]) - set(prev.get("script_domains", [])))
            new_scripts = sorted(set(current["scripts"]) - set(prev.get("scripts", [])))
            if new_domains:
                send_alert("critical", f"New external script domain on {url}",
                           {"url": url, "new_domains": new_domains, "new_scripts": new_scripts}, url,
                           rule="page_tampering", app=t.name, key=f"{url}|domains|{new_domains}")
            elif new_scripts:
                send_alert("high", f"New script on {url} outside a deploy",
                           {"url": url, "new_scripts": new_scripts}, url,
                           rule="page_tampering", app=t.name, key=f"{url}|scripts|{new_scripts}")
            elif t.kind == "static" and current["html_hash"] != prev.get("html_hash"):
                send_alert("critical", f"Static page content changed outside a deploy: {url}",
                           {"url": url, "was": prev.get("html_hash"), "now": current["html_hash"]}, url,
                           rule="page_tampering", app=t.name, key=f"{url}|html|{current['html_hash']}")


def run_probes(targets: list[Target]) -> None:
    with httpx.Client(headers={"User-Agent": UA}, follow_redirects=True) as client:
        for t in targets:
            for fn in (lambda: check_uptime(t, client), lambda: check_tls(t), lambda: check_dns(t),
                       lambda: check_pages(t, client)):
                try:
                    fn()
                except Exception:  # one broken target must not stop the rest
                    log.exception("probe failed for %s", t.name)
