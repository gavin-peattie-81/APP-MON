# App Monitor

Intrusion monitoring for the web apps in the Render workspace, built from the
*Web app intrusion monitoring: build guide* (11 Dec 2026). It is one small
Python service that watches every app, spots early signs of attack, and alerts
a person within minutes.

## What it does

| Area | How | Guide phase |
|---|---|---|
| Alert router | `send_alert(severity, title, details, link)`: dedupes repeats into one alert with a count, re-alerts only when severity rises. Critical alerts go to Slack/Teams and SMS (Zoom Phone, or Twilio), high to Slack/Teams and email, medium to Slack/Teams, low to a daily digest email | 1 |
| Uptime | GET every app URL every 5 min; alert after 2 failures, and again on recovery | 1 |
| TLS expiry | Alert when a certificate expires within 14 days (critical within 3) | 1 |
| DNS changes | A, AAAA, CNAME and NS records for custom domains; NS/CNAME changes are high | 1 |
| Page integrity | Hashes key pages and their script list. A new external script domain is critical, a new script is high, and any HTML change on a static site is critical. Checks are quiet for 20 min after a Render deploy | 1 |
| Request-log rules | Polls Render's logs API (client IP, path, status, bytes, user agent) for every web service: injection patterns, sensitive-path probing, exposed `.env`/`.git`, failed logins on configured login paths, 5xx spikes, traffic from one IP, bulk downloads | 2 |
| Auth-event rules | Apps POST events to `/ingest`: brute force, credential stuffing, login success after failures, impossible travel, new admin/role/API key, large exports, export after a password or email change | 2–3 |
| Render account watch | All services in the workspace: unexpected deploy triggers, env var changes (values hashed, never stored), build/start command and repo changes, custom domain changes, services created or deleted | Render section |
| Dashboard | Alerts by app, severity and rule; alert detail with triage (acknowledge, real, false alarm); per-rule precision for the monthly review; a "send test alert" button | 2, 4 |
| Self-protection | Dead-man's switch ping (`HEARTBEAT_URL`), an alert if a monitor task fails 3 times in a row, and the monitor runs in a different workspace from the apps it watches | Hardening |

Thresholds are the guide's starting points (see `monitor/rules.py`). Tune them
after two weeks of real traffic.

## Layout

```
monitor/
  config.py        settings from env vars; targets.yaml loader; IP allowlist
  db.py            Postgres schema: alerts, auth_events, state
  alerts.py        alert router (dedupe, Slack/Teams, Twilio SMS, SMTP email, digest)
  rules.py         detection rules (pure logic, unit tested) + Render log parser
  probes.py        uptime, TLS, DNS, page integrity
  render_api.py    Render REST API client
  render_watch.py  Render workspace change detection
  worker.py        background loop: logs, rules, probes, Render watch, heartbeat
  web.py           FastAPI dashboard, /ingest, /healthz
targets.yaml       the apps to watch (15 web services and 3 static sites, in rollout order)
render.yaml        Render Blueprint: web service, worker, Postgres, env group
```

## Deploy on Render

1. Push this repo to GitHub.
2. In Render, switch to **My Workspace** (not the workspace the apps are in),
   then **New → Blueprint** and pick this repo. This creates `app-mon-web`,
   `app-mon-worker`, `app-mon-db` and the `app-mon-secrets` env group.
3. Fill in the env group values when prompted:
   - `RENDER_API_KEY`: a key from an account that can read the apps' workspace.
     Render keys are account-wide, so keep this key only in this workspace.
   - `RENDER_OWNER_ID` is preset to the apps' workspace (`tea-d805ojt7vvec73dtvr30`).
   - At least one chat channel (`SLACK_WEBHOOK_URL` or `TEAMS_WEBHOOK_URL`).
   - SMS for critical alerts: `SMS_TO` (comma-separated E.164 numbers) plus
     Zoom Phone (see below) or Twilio (`TWILIO_*`, with `SMS_PROVIDER=twilio`), and SMTP (`SMTP_*`,
     `EMAIL_FROM`, `EMAIL_TO`) for high alerts and the digest.
   - `PUBLIC_URL` (the web service URL) so alerts link back to the dashboard,
     and `RUNBOOK_URL`.
   - `ALLOWLIST_IPS`: office IPs, uptime checkers, payment webhooks.
4. On the worker, set `HEARTBEAT_URL` to a ping URL from a free heartbeat
   service (for example healthchecks.io), set to alert after 10 minutes of silence.
5. The dashboard password and ingest token are generated for you. Find them
   in the `app-mon-web` service's Environment tab.
6. Put the dashboard behind SSO with MFA (for example Cloudflare Access on a
   custom domain). Basic auth is the fallback, not the target.
7. Open the dashboard and send a test alert of each severity. Check that it
   arrives on every channel, including SMS.

The first Render watch run only records a baseline, so expect no alerts from
it. Probe URLs fill in from Render after that run.

## Zoom Phone SMS

Critical alerts are sent as SMS through the Zoom Phone API
(`POST /v2/phone/sms/messages`). To set it up:

1. In the Zoom App Marketplace, create a **Server-to-Server OAuth** app on
   the account that holds the Zoom Phone licence.
2. Add the SMS send scope (`phone_sms:write:admin`, or the granular SMS write
   scope the Marketplace offers), then activate the app.
3. Set `ZOOM_ACCOUNT_ID`, `ZOOM_CLIENT_ID` and `ZOOM_CLIENT_SECRET` from the
   app's credentials page.
4. Set `ZOOM_SMS_FROM` to an SMS-enabled Zoom Phone number in E.164 format
   (for example `+61...`). The number must be assigned to a user, call queue,
   auto receptionist or the API endpoint. It must also meet the country's SMS
   registration rules (10DLC in the US).
5. Send a critical test alert from the dashboard.

The monitor sends one message per recipient, so several US or Canadian numbers
do not become a group thread. Messages are cut to Zoom's 500-character limit.
Failures are written to the worker's log, and the alert still goes to chat.

## Sending auth events from an app

Request-log rules work with no app changes. Login, admin and export rules
need each app to post events:

```http
POST https://<app-mon-web>/ingest
Authorization: Bearer <INGEST_TOKEN>
Content-Type: application/json

[{"app": "TDC_Support", "event": "login_failed", "ip": "203.0.113.7", "user": "alice@example.com", "country": "AU"}]
```

`event` is one of `login_failed`, `login_success`, `admin_created`,
`role_changed`, `api_key_created`, `password_changed`, `email_changed` or
`export` (with `records` and/or `bytes`). `timestamp` (ISO 8601) is optional.
`country` drives the impossible-travel rule; take it from a header such as
Cloudflare's `CF-IPCountry`. Keys in `extra` that look like secrets are
redacted. Never send passwords or tokens.

A quicker option for brute force: add the app's login path to
`login_paths` in `targets.yaml`. Failed POSTs (400/401/403/422) to that path
in Render's request logs then count as failed logins.

## Run locally

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements.txt pytest
.venv/Scripts/python -m pytest -q
# with a Postgres DATABASE_URL and the env vars above:
uvicorn monitor.web:app --reload
python -m monitor.worker
```

## Not covered yet

- **Long-term log store.** Render keeps logs for a limited time that depends on
  the plan. For the guide's 90-day retention, add a workspace log stream to
  Grafana Cloud, Better Stack or similar. The monitor keeps alerts and auth
  events for 90 days.
- **Edge WAF.** Put Cloudflare in front of the custom domains and turn on
  managed rules and bot protection. telcodatacloud.com already uses
  Cloudflare nameservers.
- **Render audit logs** (team invites, role changes, API key creation) depend
  on the Render plan and are not polled.
- **Host agents** (Wazuh/Falco) do not apply on Render, which has no servers of
  your own. Dependency scanning (Trivy, Dependabot) belongs in each app's CI.
- **Automated responses** (blocking IPs, revoking sessions) are Phase 4 and
  need the Cloudflare API and per-app hooks.
