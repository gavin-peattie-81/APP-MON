"""Postgres storage: alerts, ingested auth events and small bits of probe state."""
from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id           BIGSERIAL PRIMARY KEY,
    fingerprint  TEXT NOT NULL,
    severity     TEXT NOT NULL,
    rule         TEXT NOT NULL,
    app          TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL,
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    link         TEXT NOT NULL DEFAULT '',
    count        INTEGER NOT NULL DEFAULT 1,
    status       TEXT NOT NULL DEFAULT 'open',   -- open | acked | real | false_alarm
    notified     BOOLEAN NOT NULL DEFAULT FALSE,
    digested     BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    acked_by     TEXT NOT NULL DEFAULT '',
    acked_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS alerts_fp_idx ON alerts (fingerprint, last_seen DESC);
CREATE INDEX IF NOT EXISTS alerts_seen_idx ON alerts (last_seen DESC);

CREATE TABLE IF NOT EXISTS auth_events (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL,
    app        TEXT NOT NULL,
    event      TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    username   TEXT NOT NULL DEFAULT '',
    country    TEXT NOT NULL DEFAULT '',
    records    BIGINT NOT NULL DEFAULT 0,
    bytes      BIGINT NOT NULL DEFAULT 0,
    extra      JSONB NOT NULL DEFAULT '{}'::jsonb,
    received   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS auth_events_ts_idx ON auth_events (ts);

CREATE TABLE IF NOT EXISTS state (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated    TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""


@contextmanager
def connect() -> Iterator[psycopg.Connection]:
    if not settings.database_url:
        raise RuntimeError("DATABASE_URL is not set")
    with psycopg.connect(settings.database_url, row_factory=dict_row, autocommit=True) as conn:
        yield conn


def init_db() -> None:
    with connect() as conn:
        conn.execute(SCHEMA)


def get_state(key: str, default: Any = None) -> Any:
    with connect() as conn:
        row = conn.execute("SELECT value FROM state WHERE key = %s", (key,)).fetchone()
    return row["value"] if row else default


def set_state(key: str, value: Any) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT INTO state (key, value, updated) VALUES (%s, %s::jsonb, now())
               ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated = now()""",
            (key, json.dumps(value)),
        )


def prune(retention_days: int) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM auth_events WHERE ts < now() - make_interval(days => %s)", (retention_days,))
        conn.execute(
            "DELETE FROM alerts WHERE last_seen < now() - make_interval(days => %s)", (max(retention_days, 365),)
        )
