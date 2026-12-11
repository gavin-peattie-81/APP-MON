"""Thin client for the Render REST API (https://api.render.com/v1)."""
from __future__ import annotations

import logging
import time
from typing import Any

import httpx

from .config import settings

log = logging.getLogger("monitor.render")
BASE = "https://api.render.com/v1"


class RenderAPI:
    def __init__(self, api_key: str | None = None, owner_id: str | None = None):
        self.owner_id = owner_id or settings.render_owner_id
        self.client = httpx.Client(
            base_url=BASE,
            headers={"Authorization": f"Bearer {api_key or settings.render_api_key}", "Accept": "application/json"},
            timeout=30,
        )

    def _get(self, path: str, params: dict | list | None = None) -> Any:
        for attempt in range(3):
            resp = self.client.get(path, params=params)
            if resp.status_code == 429:
                time.sleep(int(resp.headers.get("Retry-After", "5")))
                continue
            resp.raise_for_status()
            return resp.json()
        resp.raise_for_status()

    def _paged(self, path: str, item_key: str, params: dict | None = None, limit: int = 100) -> list[dict]:
        out: list[dict] = []
        cursor = None
        while True:
            p = dict(params or {}, limit=limit)
            if cursor:
                p["cursor"] = cursor
            page = self._get(path, p)
            if not page:
                break
            out.extend(item[item_key] for item in page if item_key in item)
            if len(page) < limit:
                break
            cursor = page[-1].get("cursor")
            if not cursor:
                break
        return out

    def services(self) -> list[dict]:
        return self._paged("/services", "service", {"ownerId": self.owner_id})

    def service(self, service_id: str) -> dict:
        return self._get(f"/services/{service_id}")

    def deploys(self, service_id: str, limit: int = 20) -> list[dict]:
        page = self._get(f"/services/{service_id}/deploys", {"limit": limit})
        return [item["deploy"] for item in page if "deploy" in item]

    def env_vars(self, service_id: str) -> list[dict]:
        return self._paged(f"/services/{service_id}/env-vars", "envVar")

    def custom_domains(self, service_id: str) -> list[dict]:
        return self._paged(f"/services/{service_id}/custom-domains", "customDomain")

    def logs(self, resources: list[str], start: str, end: str, log_type: str = "request", limit: int = 100) -> dict:
        """One page of logs. Returns {'logs': [...], 'hasMore': bool, 'nextStartTime', 'nextEndTime'}."""
        params: list[tuple[str, str]] = [
            ("ownerId", self.owner_id),
            ("startTime", start),
            ("endTime", end),
            ("direction", "forward"),
            ("limit", str(limit)),
            ("type", log_type),
        ]
        params += [("resource", r) for r in resources]
        return self._get("/logs", params)
