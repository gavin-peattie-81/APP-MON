"""The alert router: dedupe, store, and notify by severity.

    critical -> Slack/Teams + SMS (Zoom Phone or Twilio) (acknowledge in 15 minutes, any hour)
    high     -> Slack/Teams + email      (acknowledge in 1 hour, business hours)
    medium   -> Slack/Teams              (review the same day)
    low      -> daily digest email       (review weekly)

Repeats of the same rule and key within DEDUPE_MINUTES are folded into one
alert with a count; people are only notified again if the severity rises.
"""
from __future__ import annotations

import hashlib
import json
import logging
import smtplib
import time
from email.message import EmailMessage
from typing import Any

import httpx

from . import db
from .config import settings

log = logging.getLogger("monitor.alerts")

SEVERITIES = ["low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
EMOJI = {"low": ":information_source:", "medium": ":warning:", "high": ":rotating_light:", "critical": ":fire:"}

# One-line "what to do" per rule, shown in every alert.
FIRST_ACTION = {
    "brute_force": "Check the IP in the linked logs; block it at the edge for 24h if it is not yours.",
    "credential_stuffing": "Block the IP at the edge and check for any successful logins from it.",
    "login_after_failures": "Treat as possible account takeover: revoke the account's sessions and force a password reset.",
    "path_probing": "Usually a scanner. Confirm every probed path returned 404/403; block the IP if it persists.",
    "injection": "Open the request in the logs; if it returned 200/500 check the endpoint for injection and patch it.",
    "privilege_change": "Confirm with the app owner that this admin/role/key change was expected; revoke it if not.",
    "impossible_travel": "Revoke the account's sessions and contact the user to confirm both logins.",
    "bulk_data_access": "Confirm the export was expected; if not, revoke the session and preserve logs.",
    "page_tampering": "Compare the page with the last deploy; if not yours, put the app in maintenance and rotate secrets.",
    "error_spike": "Check recent deploys and the app's error logs; look for an attack hitting one endpoint.",
    "traffic_spike": "Check whether a few IPs dominate; rate-limit or block them at the edge.",
    "uptime": "Open the app and its Render events; check for a failed deploy or an outage.",
    "tls_expiry": "Renew or re-issue the certificate (check the custom domain in Render).",
    "dns_change": "Confirm the DNS change was made by your team; if not, lock the registrar account and revert.",
    "render_deploy": "Confirm someone on the team triggered this deploy.",
    "render_env_change": "Confirm the env var change was expected; if not, rotate the affected secrets.",
    "render_settings_change": "Confirm the build/start command or settings change was expected.",
    "render_domain_change": "Confirm the custom domain change was expected; an unknown domain can mean hijack.",
    "render_new_service": "Confirm the new service was created by your team.",
    "monitor": "Check the monitor's own logs in Render.",
    "test": "This is a test alert; no action needed.",
}


def fingerprint(rule: str, app: str, key: str) -> str:
    return hashlib.sha256(f"{rule}|{app}|{key}".encode()).hexdigest()[:32]


def send_alert(
    severity: str,
    title: str,
    details: dict[str, Any] | None = None,
    link: str = "",
    *,
    rule: str = "manual",
    app: str = "",
    key: str = "",
) -> int | None:
    """Store an alert (or fold it into an open duplicate) and notify by severity.

    Returns the alert id.
    """
    if severity not in RANK:
        severity = "medium"
    details = dict(details or {})
    details.setdefault("first_action", FIRST_ACTION.get(rule, "Open the linked logs and decide real or false alarm."))
    fp = fingerprint(rule, app, key or title)

    with db.connect() as conn:
        row = conn.execute(
            """SELECT id, severity FROM alerts
               WHERE fingerprint = %s AND status IN ('open', 'acked')
                 AND last_seen > now() - make_interval(mins => %s)
               ORDER BY last_seen DESC LIMIT 1""",
            (fp, settings.dedupe_minutes),
        ).fetchone()
        if row:
            escalated = RANK[severity] > RANK[row["severity"]]
            conn.execute(
                """UPDATE alerts SET count = count + 1, last_seen = now(), details = %s::jsonb,
                       severity = CASE WHEN %s THEN %s ELSE severity END,
                       status = CASE WHEN %s THEN 'open' ELSE status END
                   WHERE id = %s""",
                (json.dumps(details, default=str), escalated, severity, escalated, row["id"]),
            )
            if not escalated:
                return row["id"]
            alert_id = row["id"]
        else:
            alert_id = conn.execute(
                """INSERT INTO alerts (fingerprint, severity, rule, app, title, details, link)
                   VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s) RETURNING id""",
                (fp, severity, rule, app, title, json.dumps(details, default=str), link),
            ).fetchone()["id"]

    if severity == "low":
        return alert_id  # goes out in the daily digest

    _notify(alert_id, severity, title, details, link, rule, app)
    with db.connect() as conn:
        conn.execute("UPDATE alerts SET notified = TRUE WHERE id = %s", (alert_id,))
    return alert_id


def _alert_url(alert_id: int) -> str:
    return f"{settings.public_url}/alerts/{alert_id}" if settings.public_url else ""


def _text(alert_id: int, severity: str, title: str, details: dict, link: str, rule: str, app: str) -> str:
    lines = [f"[{severity.upper()}] {title}", f"App: {app or '-'}   Rule: {rule}"]
    for k, v in details.items():
        if k == "first_action":
            continue
        val = json.dumps(v, default=str) if isinstance(v, (dict, list)) else str(v)
        lines.append(f"{k}: {val[:300]}")
    lines.append(f"First action: {details.get('first_action')}")
    if link:
        lines.append(f"Logs: {link}")
    if _alert_url(alert_id):
        lines.append(f"Alert: {_alert_url(alert_id)}")
    if settings.runbook_url:
        lines.append(f"Runbook: {settings.runbook_url}")
    return "\n".join(lines)


def _notify(alert_id: int, severity: str, title: str, details: dict, link: str, rule: str, app: str) -> None:
    text = _text(alert_id, severity, title, details, link, rule, app)
    _post_chat(severity, text)
    if severity == "critical":
        _send_sms(f"[CRITICAL] {app}: {title} {_alert_url(alert_id)}".strip()[:300])
    if severity == "high":
        _send_email(f"[HIGH] {app}: {title}", text)


def _post_chat(severity: str, text: str) -> None:
    if settings.slack_webhook_url:
        try:
            httpx.post(settings.slack_webhook_url, json={"text": f"{EMOJI[severity]} {text}"}, timeout=10)
        except httpx.HTTPError as exc:
            log.error("slack post failed: %s", exc)
    if settings.teams_webhook_url:
        try:
            httpx.post(settings.teams_webhook_url, json={"text": text.replace("\n", "  \n")}, timeout=10)
        except httpx.HTTPError as exc:
            log.error("teams post failed: %s", exc)
    if not (settings.slack_webhook_url or settings.teams_webhook_url):
        log.warning("no chat channel configured; alert only stored: %s", text.splitlines()[0])


def _zoom_configured() -> bool:
    s = settings
    return bool(s.zoom_account_id and s.zoom_client_id and s.zoom_client_secret and s.zoom_sms_from)


def _twilio_configured() -> bool:
    s = settings
    return bool(s.twilio_account_sid and s.twilio_auth_token and s.twilio_from)


def _send_sms(body: str) -> None:
    s = settings
    provider = s.sms_provider or ("zoom" if _zoom_configured() else "twilio")
    if not s.sms_to:
        log.warning("SMS_TO not set; critical alert sent to chat only")
    elif provider == "zoom" and _zoom_configured():
        _send_sms_zoom(body)
    elif provider == "twilio" and _twilio_configured():
        _send_sms_twilio(body)
    else:
        log.warning("SMS provider '%s' not configured; critical alert sent to chat only", provider)


_zoom_token: dict[str, Any] = {"value": "", "expires": 0.0}


def _zoom_access_token() -> str:
    """Server-to-Server OAuth token, cached until a minute before it expires (tokens last 1 hour)."""
    if _zoom_token["value"] and time.time() < _zoom_token["expires"]:
        return _zoom_token["value"]
    s = settings
    resp = httpx.post(
        "https://zoom.us/oauth/token",
        data={"grant_type": "account_credentials", "account_id": s.zoom_account_id},
        auth=(s.zoom_client_id, s.zoom_client_secret),
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json()
    _zoom_token.update(value=data["access_token"], expires=time.time() + int(data.get("expires_in", 3600)) - 60)
    return _zoom_token["value"]


def _send_sms_zoom(body: str) -> None:
    """Zoom Phone: POST /v2/phone/sms/messages (message max 500 characters, numbers in E.164)."""
    s = settings
    try:
        token = _zoom_access_token()
    except (httpx.HTTPError, KeyError) as exc:
        log.error("zoom oauth failed: %s", exc)
        return
    # One request per recipient: several recipients on a US/CA number would become a group thread.
    for to in s.sms_to:
        try:
            resp = httpx.post(
                "https://api.zoom.us/v2/phone/sms/messages",
                headers={"Authorization": f"Bearer {token}"},
                json={"sender": {"phone_number": s.zoom_sms_from},
                      "to_members": [{"phone_number": to.strip()}],
                      "message": body[:500]},
                timeout=15,
            )
            if resp.status_code != 201:
                log.error("zoom sms to %s failed: %s %s", to, resp.status_code, resp.text[:300])
        except httpx.HTTPError as exc:
            log.error("zoom sms to %s failed: %s", to, exc)


def _send_sms_twilio(body: str) -> None:
    s = settings
    url = f"https://api.twilio.com/2010-04-01/Accounts/{s.twilio_account_sid}/Messages.json"
    for to in s.sms_to:
        try:
            httpx.post(url, data={"From": s.twilio_from, "To": to.strip(), "Body": body},
                       auth=(s.twilio_account_sid, s.twilio_auth_token), timeout=15)
        except httpx.HTTPError as exc:
            log.error("sms to %s failed: %s", to, exc)


def _send_email(subject: str, body: str) -> None:
    s = settings
    if not (s.smtp_host and s.email_from and s.email_to):
        log.warning("email not configured; skipped: %s", subject)
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = s.email_from
    msg["To"] = ", ".join(s.email_to)
    msg.set_content(body)
    try:
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20) as smtp:
            smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password)
            smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        log.error("email failed: %s", exc)


def send_digest() -> int:
    """Email every low-severity alert not yet digested. Returns how many were sent."""
    with db.connect() as conn:
        rows = conn.execute(
            """SELECT id, app, rule, title, count, first_seen FROM alerts
               WHERE severity = 'low' AND NOT digested ORDER BY first_seen"""
        ).fetchall()
        if not rows:
            return 0
        body = ["Low-severity alerts since the last digest:", ""]
        for r in rows:
            body.append(f"- {r['first_seen']:%Y-%m-%d %H:%M}Z  {r['app'] or '-'}  {r['rule']}  x{r['count']}  {r['title']}")
        if settings.public_url:
            body += ["", f"Dashboard: {settings.public_url}/"]
        _send_email(f"App monitor daily digest: {len(rows)} low alerts", "\n".join(body))
        conn.execute("UPDATE alerts SET digested = TRUE WHERE id = ANY(%s)", ([r["id"] for r in rows],))
    return len(rows)
