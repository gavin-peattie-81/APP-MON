"""Watch the Render workspace for changes an attacker would make.

For every service in the workspace (web, static, workers, cron jobs):
  * deploys with a trigger outside EXPECTED_DEPLOY_TRIGGERS
  * environment variables added, removed or changed (values are hashed, never stored)
  * build/start command, repo, branch and similar settings changed
  * custom domains added or removed
  * services created or deleted

The first run only records a baseline.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os

import httpx

from . import db
from .alerts import send_alert
from .render_api import RenderAPI

log = logging.getLogger("monitor.render_watch")

EXPECTED_TRIGGERS = {
    t.strip()
    for t in os.environ.get(
        "EXPECTED_DEPLOY_TRIGGERS", "new_commit,blueprint_sync,deployed_by_render,service_resumed"
    ).split(",")
    if t.strip()
}

SETTING_FIELDS = [
    "repo", "branch", "rootDir", "autoDeploy", "type",
    "serviceDetails.envSpecificDetails.buildCommand",
    "serviceDetails.envSpecificDetails.startCommand",
    "serviceDetails.envSpecificDetails.dockerCommand",
    "serviceDetails.envSpecificDetails.dockerfilePath",
    "serviceDetails.buildCommand",
    "serviceDetails.publishPath",
    "serviceDetails.schedule",
    "serviceDetails.preDeployCommand",
    "serviceDetails.plan",
    "serviceDetails.runtime",
]


def _dig(obj: dict, path: str):
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def watch(api: RenderAPI | None = None) -> None:
    api = api or RenderAPI()
    services = api.services()
    known = db.get_state("render:services")
    current = {s["id"]: s["name"] for s in services}

    if known is not None:
        for sid in sorted(set(current) - set(known)):
            send_alert("medium", f"New Render service created: {current[sid]}", {"service_id": sid},
                       rule="render_new_service", app=current[sid], key=sid)
        for sid in sorted(set(known) - set(current)):
            send_alert("high", f"Render service deleted or moved: {known[sid]}", {"service_id": sid},
                       rule="render_new_service", app=known[sid], key=f"deleted|{sid}")
    db.set_state("render:services", current)

    for svc in services:
        try:
            _watch_service(api, svc)
        except httpx.HTTPError as exc:
            log.warning("render watch failed for %s: %s", svc.get("name"), exc)


def _watch_service(api: RenderAPI, svc: dict) -> None:
    sid, name = svc["id"], svc["name"]
    dash = svc.get("dashboardUrl", "")

    # URLs for probes: onrender.com URL plus custom domains
    urls = []
    if _dig(svc, "serviceDetails.url"):
        urls.append(_dig(svc, "serviceDetails.url").rstrip("/"))
    domains = []
    if svc.get("type") in ("web_service", "static_site"):
        domains = sorted(d["name"] for d in api.custom_domains(sid))
        urls += [f"https://{d}" for d in domains]
    db.set_state(f"urls:{sid}", urls)

    # Settings
    settings_now = {f: _dig(svc, f) for f in SETTING_FIELDS if _dig(svc, f) is not None}
    _compare(f"settings:{sid}", settings_now, name, dash, "render_settings_change", "high",
             lambda changes: f"Settings changed on {name}: {', '.join(sorted(changes))}")

    # Custom domains
    prev_domains = db.get_state(f"domains:{sid}")
    if prev_domains is not None and prev_domains != domains:
        added, removed = sorted(set(domains) - set(prev_domains)), sorted(set(prev_domains) - set(domains))
        send_alert("high", f"Custom domains changed on {name}", {"added": added, "removed": removed}, dash,
                   rule="render_domain_change", app=name, key=f"{sid}|{domains}")
    db.set_state(f"domains:{sid}", domains)

    # Env vars (values hashed)
    env_now = {e["key"]: _hash(e.get("value", "")) for e in api.env_vars(sid)}
    _compare(f"env:{sid}", env_now, name, dash, "render_env_change", "high",
             lambda changes: f"Env vars changed on {name}: {', '.join(sorted(changes))}")

    # Deploys
    deploys = api.deploys(sid, limit=10)
    seen = db.get_state(f"deploys:{sid}")
    seen_ids = set(seen or [])
    for d in sorted(deploys, key=lambda d: d.get("createdAt", "")):
        if d["id"] in seen_ids:
            continue
        stamp = d.get("finishedAt") or d.get("createdAt")
        if stamp:
            db.set_state(f"last_deploy:{sid}", stamp)
        if seen is not None and d.get("trigger") not in EXPECTED_TRIGGERS:
            commit = (d.get("commit") or {}).get("message", "")[:120]
            send_alert("medium", f"{name} deployed by trigger '{d.get('trigger')}'",
                       {"deploy_id": d["id"], "status": d.get("status"), "trigger": d.get("trigger"),
                        "commit": commit, "created": d.get("createdAt")},
                       dash, rule="render_deploy", app=name, key=d["id"])
    # in-progress deploys get their finish time on a later pass; keep them out of `seen` until done
    done = [d["id"] for d in deploys if d.get("finishedAt")]
    db.set_state(f"deploys:{sid}", sorted(seen_ids | set(done))[-200:])


def _compare(key: str, now: dict, name: str, link: str, rule: str, severity: str, title) -> None:
    prev = db.get_state(key)
    db.set_state(key, now)
    if prev is None:
        return
    changes = {}
    for k in set(prev) | set(now):
        if k not in prev:
            changes[k] = "added"
        elif k not in now:
            changes[k] = "removed"
        elif prev[k] != now[k]:
            changes[k] = "changed"
    if changes:
        send_alert(severity, title(changes), {"changes": changes}, link, rule=rule, app=name,
                   key=_hash(json.dumps(now, sort_keys=True, default=str)))
