from datetime import datetime, timedelta, timezone

from monitor.probes import normalize_html, script_domains, script_sources
from monitor.rules import AuthEvent, AuthRules, Request, RequestRules, parse_render_request_log

T0 = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def req(i=0, **kw):
    base = dict(ts=T0 + timedelta(seconds=i), app="a", ip="1.2.3.4", method="GET", path="/", status=200)
    base.update(kw)
    return Request(**base)


def rules_fired(findings):
    return [(f.rule, f.severity) for f in findings]


def test_parse_render_request_log():
    entry = {
        "labels": [
            {"name": "resource", "value": "srv-x"}, {"name": "method", "value": "POST"},
            {"name": "statusCode", "value": "200"}, {"name": "host", "value": "x.onrender.com"},
            {"name": "path", "value": "/api/login"}, {"name": "type", "value": "request"},
        ],
        "message": 'clientIP="49.255.57.42" requestID="f01b" responseTimeMS=5 responseBytes=307 '
                   'userAgent="Mozilla/5.0 (Windows NT 10.0)"',
        "timestamp": "2026-12-04T05:36:52.371549061Z",
    }
    r = parse_render_request_log(entry, {"srv-x": "AppX"})
    assert r.app == "AppX" and r.ip == "49.255.57.42" and r.status == 200 and r.bytes == 307
    assert r.method == "POST" and r.path == "/api/login" and r.user_agent.startswith("Mozilla")
    assert r.ts.tzinfo is not None


def test_injection_success_is_high():
    f = RequestRules().process(req(path="/search?q=%27%20OR%201=1--", status=200))
    assert ("injection", "high") in rules_fired(f)


def test_injection_blocked_is_low_after_five():
    rr = RequestRules()
    out = []
    for i in range(5):
        out += rr.process(req(i, path="/x?q=<script>alert(1)</script>", status=403))
    assert rules_fired(out) == [("injection", "low")]


def test_benign_paths_do_not_fire():
    rr = RequestRules()
    out = []
    for i in range(100):
        out += rr.process(req(i, path="/api/admin/clients/1/time/stop", method="POST"))
    assert out == []


def test_path_probing():
    rr = RequestRules()
    out = []
    for i in range(15):
        out += rr.process(req(i, path=["/.env", "/.git/config", "/wp-login.php"][i % 3], status=404))
    assert ("path_probing", "low") in rules_fired(out)


def test_exposed_env_is_critical():
    assert ("path_probing", "critical") in rules_fired(RequestRules().process(req(path="/.env", status=200)))


def test_login_bruteforce_from_logs():
    rr = RequestRules({"a": ["/login"]})
    out = []
    for i in range(10):
        out += rr.process(req(i, path="/login", method="POST", status=401))
    assert rules_fired(out) == [("brute_force", "medium")]


def test_error_spike():
    rr = RequestRules()
    out = []
    for i in range(30):
        out += rr.process(req(i, ip=f"10.0.0.{i}", status=500))
    assert ("error_spike", "medium") in rules_fired(out)


def test_cooldown_prevents_flood():
    rr = RequestRules()
    out = []
    for i in range(200):
        out += rr.process(req(i, path="/.env", status=404))
    assert len([f for f in out if f.rule == "path_probing"]) <= 2


def ev(i=0, **kw):
    base = dict(ts=T0 + timedelta(seconds=i), app="a", event="login_failed", ip="5.6.7.8", user="bob")
    base.update(kw)
    return AuthEvent(**base)


def test_brute_force_and_success_after_failures():
    ar = AuthRules()
    out = []
    for i in range(10):
        out += ar.process(ev(i))
    out += ar.process(ev(20, event="login_success"))
    fired = rules_fired(out)
    assert ("brute_force", "medium") in fired and ("login_after_failures", "high") in fired


def test_credential_stuffing():
    ar = AuthRules()
    out = []
    for i in range(20):
        out += ar.process(ev(i * 10, user=f"user{i}"))
    assert ("credential_stuffing", "high") in rules_fired(out)


def test_impossible_travel():
    ar = AuthRules()
    ar.process(ev(0, event="login_success", country="AU"))
    out = ar.process(ev(600, event="login_success", country="RU"))
    assert ("impossible_travel", "high") in rules_fired(out)


def test_privilege_change():
    assert rules_fired(AuthRules().process(ev(event="admin_created"))) == [("privilege_change", "high")]


def test_export_after_password_change():
    ar = AuthRules()
    ar.process(ev(0, event="password_changed"))
    out = ar.process(ev(60, event="export", records=10))
    assert ("bulk_data_access", "high") in rules_fired(out)


def test_small_export_is_quiet():
    assert AuthRules().process(ev(event="export", records=10)) == []


def test_script_domains_and_normalize():
    html = ('<script src="/app.js?v=1"></script><script src="https://cdn.evil.io/x.js"></script>'
            '<script nonce="abc">1</script>')
    src = script_sources(html, "https://site.com/")
    assert src == ["https://cdn.evil.io/x.js", "https://site.com/app.js"]
    assert script_domains(src, "site.com") == ["cdn.evil.io"]
    assert normalize_html('<script nonce="a"></script>') == normalize_html('<script nonce="b"></script>')
